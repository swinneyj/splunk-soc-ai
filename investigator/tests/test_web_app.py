import contextlib
import importlib.util
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import unittest

ROOT = Path(__file__).parents[1]
auto_spec = importlib.util.spec_from_file_location("autonomous_investigator", ROOT / "autonomous_investigator.py")
auto = importlib.util.module_from_spec(auto_spec)
sys.modules["autonomous_investigator"] = auto
auto_spec.loader.exec_module(auto)
web_spec = importlib.util.spec_from_file_location("web_app", ROOT / "web_app.py")
web = importlib.util.module_from_spec(web_spec)
sys.modules["web_app"] = web
web_spec.loader.exec_module(web)


class WebSubmissionTests(unittest.TestCase):
    def test_accepts_bounded_pasted_evidence(self):
        submission = web.validate_submission({
            "evidence": "host=TEST01 password=dummy",
            "source_name": "pasted-evidence.log",
            "earliest": "-1h",
            "latest": "now",
            "host": "TEST01",
            "user": "TEST\\analyst",
        })
        self.assertEqual(submission.host, "TEST01")
        self.assertIn("password=<REDACTED>", submission.evidence)
        self.assertNotIn("dummy", submission.evidence)

    def test_requires_explicit_bounds(self):
        with self.assertRaisesRegex(ValueError, "Both earliest and latest"):
            web.validate_submission({"evidence": "host=TEST01", "source_name": "evidence.log"})

    def test_stages_notable_for_explicit_review(self):
        with TemporaryDirectory() as directory:
            app = web.InvestigationWebApp(Path(directory))
            job_id = app.stage_notable({"event_id": "event-1", "search_name": "Registered Rule"})
            status = app.job_status(job_id)
        self.assertEqual(status["state"], "review")
        self.assertEqual(status["submission"]["type"], "notable")
        self.assertEqual(status["submission"]["notable"]["event_id"], "event-1")

    def test_can_retain_unredacted_evidence_only_in_local_staging(self):
        with TemporaryDirectory() as directory:
            app = web.InvestigationWebApp(Path(directory))
            job_id = app.stage_submission({
                "evidence": "host=TEST01 password=dummy",
                "source_name": "evidence.log", "earliest": "-1h", "latest": "now",
                "retain_unredacted_local_copy": True,
            })
            job = app.jobs[job_id]
            retained = job.submission.local_evidence_path.read_text(encoding="utf-8")
            staged = job.submission.stage_path.read_text(encoding="utf-8")
        self.assertIn("password=dummy", retained)
        self.assertIn("password=<REDACTED>", staged)

    def test_maps_runner_milestones_to_progress(self):
        self.assertEqual(web.progress_from_output("Investigation database ID: test", 5), ("Creating local investigation record", 15))
        stage, progress = web.progress_from_output("=== AUTO TURN 3/5 ===", 40)
        self.assertEqual(stage, "Running automated evidence pivot 3 of 5")
        self.assertEqual(progress, 72)
        self.assertEqual(web.progress_from_output("AUTONOMOUS CONCLUSION", 90), ("Producing evidence-backed conclusion", 95))
        search_stage, search_progress = web.progress_from_output("=== SEARCH: dns_attribution ===", 15)
        self.assertIn("dns_attribution", search_stage)
        self.assertGreaterEqual(search_progress, 22)

    def test_rejects_notable_without_event_id(self):
        with TemporaryDirectory() as directory:
            app = web.InvestigationWebApp(Path(directory))
            with self.assertRaisesRegex(ValueError, "event_id"):
                app.stage_notable({"search_name": "Registered Rule"})

    def test_rejects_unsupported_file_type(self):
        with self.assertRaisesRegex(ValueError, "Supported files"):
            web.validate_submission({
                "evidence": "host=TEST01",
                "source_name": "evidence.evtx",
                "earliest": "-1h",
                "latest": "now",
            })

    def test_start_job_passes_live_flag_and_selected_model(self):
        class FakeProcess:
            pid = 4242
            stdout = iter(["[runner] Starting autonomous investigator\n", "Final report: /tmp/report.json\n"])

            def poll(self):
                return 0

            def wait(self, timeout=None):
                return 0

        with TemporaryDirectory() as directory:
            app = web.InvestigationWebApp(Path(directory))
            job_id = app.stage_submission({
                "evidence": "host=TEST01 alert=ok",
                "source_name": "evidence.log",
                "earliest": "-1h",
                "latest": "now",
                "model": "model-test-1",
            })
            with patch.object(web.subprocess, "Popen", return_value=FakeProcess()) as popen:
                app.start_job(job_id)
            for _ in range(50):
                if app.job_status(job_id)["state"] != "running":
                    break
                web.time.sleep(0.02)
            cmd = popen.call_args.args[0]
            self.assertIn("--live", cmd)
            self.assertIn("--model", cmd)
            self.assertIn("model-test-1", cmd)
            self.assertIn("PS> &", app.jobs[job_id].command_preview)
            app.cleanup()

    def test_classifies_powershell_terminal_lines(self):
        self.assertEqual(web.classify_terminal_line("PS> & python autonomous_investigator.py --live"), "cmd")
        self.assertEqual(web.classify_terminal_line("=== SEARCH: sysmon_correlation ==="), "banner")
        self.assertEqual(web.classify_terminal_line("SPL: index=Windows EventCode=3"), "spl")
        self.assertEqual(web.classify_terminal_line("Result 1: {\"EventCode\": \"3\"}"), "row")
        self.assertEqual(web.classify_terminal_line("Verdict: Benign Positive"), "highlight")
        self.assertEqual(web.classify_terminal_line("Error: connection timed out"), "error")

    def test_list_notables_preserves_custom_fields_and_builds_unique_labels(self):
        rows = [
            {
                "_time": "2026-12-10 04:40:15.000 EST",
                "event_id": "memory-dump-000001",
                "title": "Linux Memory Dumping Activity Detected on $dest$",
                "Destination": "host-0184.example.invalid",
                "message": "A known memory dumping utility was executed.",
                "Audit ID": "1001506",
                "Command Executed": "grep -I -q -E example",
                "status": "New",
            },
            {
                "_time": "2026-12-10 04:40:15.000 EST",
                "eventId": "memory-dump-000002",
                "rule_name": "Linux Memory Dumping Activity Detected",
                "dest": "host-0185.example.invalid",
                "status_label": "In Progress",
            },
        ]
        result = auto.runner.SearchResult("live-open-notables-web", "", "", "", rows)
        with TemporaryDirectory() as directory:
            app = web.InvestigationWebApp(Path(directory))
            with patch.object(auto.runner, "create_splunk_client") as create_client:
                create_client.return_value.search.return_value = result
                notables = app.list_notables(force_refresh=True)
                spl = create_client.return_value.search.call_args.args[1]
            try:
                self.assertIn("coalesce(status_label, event_status, status)", spl)
                self.assertIn("| table _time event_id", spl)
                self.assertIn("drilldown_url *", spl)
                self.assertEqual(notables[0]["event_id"], "memory-dump-000001")
                self.assertEqual(notables[0]["dest"], "host-0184.example.invalid")
                self.assertEqual(notables[0]["description"], "A known memory dumping utility was executed.")
                self.assertEqual(notables[0]["Audit ID"], "1001506")
                self.assertIn("host-0184.example.invalid", notables[0]["_display_label"])
                self.assertIn("memory-dump-000001", notables[0]["_display_label"])
                self.assertEqual(notables[1]["event_id"], "memory-dump-000002")
                self.assertNotEqual(notables[0]["_display_label"], notables[1]["_display_label"])
            finally:
                app.cleanup()

    def test_health_and_sop_lookup_report_registered_contracts(self):
        with TemporaryDirectory() as directory, patch.dict(
            web.os.environ, {"SPLUNK_INVESTIGATOR_PLAYBOOK_ROOT": ""}, clear=False
        ):
            app = web.InvestigationWebApp(Path(directory))
            health = app.health_status()
            self.assertEqual(health["status"], "ok")
            self.assertIsInstance(health["registered_contracts"], list)
            sop = app.lookup_sop("Endpoint - Suspicious LotL Process Outbound Connection - Rule")
            self.assertTrue(sop["sop_found"])
            self.assertIn("SOP", sop["sop_filename"])

    def test_cloud_es_profile_keeps_cac_transport_and_separate_recent_runs(self):
        with TemporaryDirectory() as directory:
            workspace = Path(directory)
            db_path = workspace / "splunk_investigations_cloud_es.sqlite3"
            with patch.dict(web.os.environ, {"SPLUNK_INVESTIGATOR_SQLITE": str(db_path), "SPLUNK_CLOUD_ES_URL": ""}):
                app = web.InvestigationWebApp(workspace, environment="cloud-es")
                try:
                    health = app.health_status()
                    self.assertEqual(health["environment"]["id"], "cloud-es")
                    self.assertEqual(health["environment"]["transport"], "powershell_cloud_es")
                    self.assertTrue(health["environment"]["base_url"].startswith("https://splunk-cloud.test"))
                    with patch.object(app, "match_contract_for_rule", return_value={"playbook_id": "test"}):
                        job_id = app.stage_notable({"event_id": "cloud-es-event-1", "search_name": "Registered Rule"})
                    self.assertTrue(db_path.is_file())
                    self.assertEqual(app.job_status(job_id)["environment"], "cloud-es")
                finally:
                    app.cleanup()

    def test_cloud_es_recent_runs_are_isolated_and_persist_across_restart(self):
        with TemporaryDirectory() as directory:
            workspace = Path(directory)
            db_path = workspace / "splunk_investigations_cloud_es.sqlite3"
            with patch.dict(web.os.environ, {"SPLUNK_INVESTIGATOR_SQLITE": str(db_path), "SPLUNK_CLOUD_ES_URL": ""}):
                app1 = web.InvestigationWebApp(workspace, environment="cloud-es")
                with patch.object(app1, "match_contract_for_rule", return_value={"playbook_id": "test"}):
                    job_id = app1.stage_notable({"event_id": "cloud-es-event-1", "search_name": "Cloud ES Registered Rule"})
                with app1.lock:
                    app1.jobs[job_id].state = "completed"
                    app1.jobs[job_id].stage = "Investigation completed"
                    app1.jobs[job_id].progress_percent = 100
                app1._emit_event(app1.jobs[job_id], "[web] Final assessment and report are ready.", kind="highlight")
                app1.cleanup()

                app2 = web.InvestigationWebApp(workspace, environment="cloud-es")
                try:
                    status = app2.job_status(job_id)
                    self.assertEqual(status["environment"], "cloud-es")
                    self.assertEqual(status["state"], "completed")
                    self.assertEqual(status["submission"]["notable"]["event_id"], "cloud-es-event-1")
                    self.assertIn(job_id, [item["id"] for item in app2.list_jobs()])
                finally:
                    app2.cleanup()

    def test_cloud_es_health_keeps_cac_powershell_requirements(self):
        with TemporaryDirectory() as directory:
            app = web.InvestigationWebApp(Path(directory), environment="cloud-es")
            try:
                health = app.health_status()
                self.assertEqual(health["environment"]["id"], "cloud-es")
                self.assertEqual(health["environment"]["transport"], "powershell_cloud_es")
                self.assertTrue(health["checks"]["rest_client_script"])
                self.assertTrue(health["checks"]["sqlite"])
                self.assertTrue(health["checks"]["storage"])
                self.assertEqual(health["storage"]["backend"], "sqlite")
            finally:
                app.cleanup()

    def test_sqlite_health_is_live_ready_without_psql_on_windows_cloud_es(self):
        prev_env = web.investigator.runner.active_environment()
        with TemporaryDirectory() as directory:
            app = web.InvestigationWebApp(Path(directory), environment="cloud-es")
            try:
                with patch.dict(web.os.environ, {"SPLUNK_INVESTIGATOR_STORAGE": "sqlite"}, clear=False), \
                     patch.object(app, "get_contracts", return_value=[]), \
                     patch.object(web.investigator.runner, "playbook_root", return_value="/mock/playbooks"), \
                     patch.object(web.investigator.runner, "storage_backend_info", return_value={"backend": "sqlite", "target": "/mock/db.sqlite3"}), \
                     patch.object(web.os, "name", "nt"), \
                     patch.object(web.shutil, "which", return_value="C:/Windows/System32/WindowsPowerShell/v1.0/powershell.exe"), \
                     patch.object(web.investigator.runner, "resolve_psql_binary", side_effect=RuntimeError("psql missing")):
                    health = app.health_status()
                self.assertTrue(health["live_execution_ready"])
                self.assertFalse(health["checks"]["psql"])
                self.assertTrue(health["checks"]["sqlite"])
                self.assertFalse(any("PostgreSQL" in note for note in health["notes"]))
            finally:
                app.cleanup()
                web.investigator.runner.set_active_environment(prev_env)

    def test_recent_runs_persist_across_full_app_restart(self):
        with TemporaryDirectory() as directory:
            workspace = Path(directory)
            db_path = workspace / "splunk_investigations_lab.sqlite3"
            with patch.dict(web.os.environ, {"SPLUNK_INVESTIGATOR_SQLITE": str(db_path), "SPLUNK_CLOUD_ES_URL": ""}):
                app1 = web.InvestigationWebApp(workspace, environment="lab")
                notable_job_id = app1.stage_notable({
                    "event_id": "lab-event-42",
                    "search_name": "Access - Inactive Account Usage - Rule",
                    "rule_title": "Inactive account 00505698c29d",
                })
                ad_hoc_job_id = app1.stage_submission({
                    "evidence": "host=Lab01 user=00505698c29d",
                    "source_name": "lab-sample.log",
                    "earliest": "-1h",
                    "latest": "now",
                    "model": "model-test-1",
                })
                # Simulate a completed run and an interrupted in-flight run before restart.
                with app1.lock:
                    app1.jobs[notable_job_id].state = "completed"
                    app1.jobs[notable_job_id].stage = "Investigation completed"
                    app1.jobs[notable_job_id].progress_percent = 100
                    app1.jobs[notable_job_id].output = "Verdict: Inconclusive"
                    app1.jobs[notable_job_id].persisted_elapsed_seconds = 12.4
                    app1.jobs[ad_hoc_job_id].state = "running"
                    app1.jobs[ad_hoc_job_id].stage = "Executing Splunk search: turn-zero-drilldown"
                    app1.jobs[ad_hoc_job_id].progress_percent = 30
                app1._emit_event(app1.jobs[notable_job_id], "[web] Final assessment and report are ready.", kind="highlight")
                app1._persist_job(ad_hoc_job_id)
                app1.cleanup()

                # Start a completely new InvestigationWebApp instance pointing at the same SQLite DB.
                app2 = web.InvestigationWebApp(workspace, environment="lab")
                try:
                    listed_ids = [item["id"] for item in app2.list_jobs()]
                    self.assertIn(notable_job_id, listed_ids)
                    self.assertIn(ad_hoc_job_id, listed_ids)

                    completed = app2.job_status(notable_job_id)
                    self.assertEqual(completed["state"], "completed")
                    self.assertEqual(completed["progress_percent"], 100)
                    self.assertEqual(completed["elapsed_seconds"], 12.4)
                    self.assertEqual(completed["submission"]["notable"]["event_id"], "lab-event-42")
                    self.assertTrue(any("Final assessment" in ev["text"] for ev in completed["events"]))

                    interrupted = app2.job_status(ad_hoc_job_id)
                    self.assertEqual(interrupted["state"], "cancelled")
                    self.assertIn("restarted", interrupted["error"].lower())
                finally:
                    app2.cleanup()

    def test_delete_job_removes_saved_record_and_rejects_running_job(self):
        with TemporaryDirectory() as directory:
            workspace = Path(directory)
            db_path = workspace / "splunk_investigations_lab.sqlite3"
            with patch.dict(web.os.environ, {"SPLUNK_INVESTIGATOR_SQLITE": str(db_path), "SPLUNK_CLOUD_ES_URL": ""}):
                app1 = web.InvestigationWebApp(workspace, environment="lab")
                saved_id = app1.stage_notable({"event_id": "lab-delete-1", "search_name": "Test Rule"})
                running_id = app1.stage_notable({"event_id": "lab-running-1", "search_name": "Test Rule"})
                with app1.lock:
                    app1.jobs[running_id].state = "running"
                app1._persist_job(running_id)

                with self.assertRaisesRegex(ValueError, "Stop the running investigation"):
                    app1.delete_job(running_id)

                app1.delete_job(saved_id)
                self.assertNotIn(saved_id, app1.jobs)
                app1.cleanup()

                # Verify deletion persists across restart.
                app2 = web.InvestigationWebApp(workspace, environment="lab")
                try:
                    listed_ids = [item["id"] for item in app2.list_jobs()]
                    self.assertNotIn(saved_id, listed_ids)
                    self.assertIn(running_id, listed_ids)
                finally:
                    app2.cleanup()

    def test_persists_demo_completion_failure_cancellation_and_upgrades_legacy_schema(self):
        with TemporaryDirectory() as directory:
            workspace = Path(directory)
            db_path = workspace / "splunk_investigations_lab.sqlite3"
            # Pre-create the earlier 16-column web_recent_runs schema to verify ALTER TABLE migration.
            with contextlib.closing(web.sqlite3.connect(db_path)) as conn, conn:
                conn.execute("""
                    CREATE TABLE web_recent_runs (
                        id TEXT PRIMARY KEY,
                        environment TEXT NOT NULL,
                        state TEXT NOT NULL,
                        model TEXT NOT NULL,
                        demo INTEGER NOT NULL DEFAULT 0,
                        created_at TEXT NOT NULL,
                        started_at REAL,
                        finished_at REAL,
                        stage TEXT NOT NULL,
                        progress_percent INTEGER NOT NULL,
                        report_path TEXT,
                        error TEXT,
                        command_preview TEXT,
                        output TEXT,
                        activity TEXT NOT NULL,
                        submission TEXT NOT NULL
                    )
                """)
                conn.commit()

            with patch.dict(web.os.environ, {"SPLUNK_INVESTIGATOR_SQLITE": str(db_path), "SPLUNK_CLOUD_ES_URL": ""}):
                app1 = web.InvestigationWebApp(workspace, environment="lab")
                # 1. Failed subprocess run persists failure state & exit code.
                fail_script = workspace / "autonomous_investigator.py"
                fail_script.write_text("import sys\nprint('[runner] Boom', flush=True)\nsys.exit(2)\n", encoding="utf-8")
                fail_id = app1.stage_submission({
                    "evidence": "host=Lab02 alert=fail",
                    "source_name": "fail.log",
                    "earliest": "-1h",
                    "latest": "now",
                })
                app1.start_job(fail_id)
                for _ in range(50):
                    if app1.job_status(fail_id)["state"] != "running":
                        break
                    web.time.sleep(0.05)
                self.assertEqual(app1.job_status(fail_id)["state"], "failed")

                # 2. Demo run completion persists across restart.
                demo_id = app1.stage_demo()
                with patch.object(web.time, "sleep", return_value=None):
                    app1._run_demo_job(demo_id)
                self.assertEqual(app1.job_status(demo_id)["state"], "completed")

                # 3. Staged ad-hoc job survives restart and can still be launched afterwards.
                staged_id = app1.stage_submission({
                    "evidence": "host=Lab03 alert=staged",
                    "source_name": "staged.log",
                    "earliest": "-1h",
                    "latest": "now",
                })
                app1.cleanup()

                app2 = web.InvestigationWebApp(workspace, environment="lab")
                try:
                    failed_after = app2.job_status(fail_id)
                    self.assertEqual(failed_after["state"], "failed")
                    self.assertIn("code 2", failed_after["error"])

                    demo_after = app2.job_status(demo_id)
                    self.assertEqual(demo_after["state"], "completed")
                    self.assertTrue(demo_after["demo"])
                    self.assertEqual(demo_after["progress_percent"], 100)

                    # Re-hydrates missing temp stage file on start after restart.
                    fail_script.write_text("print('Final report: /tmp/ok.json', flush=True)\n", encoding="utf-8")
                    app2.start_job(staged_id)
                    for _ in range(50):
                        if app2.job_status(staged_id)["state"] != "running":
                            break
                        web.time.sleep(0.05)
                    self.assertEqual(app2.job_status(staged_id)["state"], "completed")
                finally:
                    app2.cleanup()

    def test_can_switch_between_local_lab_and_cloud_es(self):
        with TemporaryDirectory() as directory:
            app = web.InvestigationWebApp(Path(directory), environment="local")
            try:
                health = app.health_status()
                ids = [item["id"] for item in health["environments"]]
                self.assertEqual(ids, ["local", "lab", "cloud-es"])
                self.assertEqual(health["environment"]["id"], "local")
                self.assertFalse(health["environment"]["splunk_connected"])
                self.assertTrue(health["live_execution_ready"])
                with self.assertRaisesRegex(ValueError, "Incident Review"):
                    app.list_notables(force_refresh=True)
                with self.assertRaisesRegex(ValueError, "Incident Review"):
                    app.stage_notable({"event_id": "event-1", "search_name": "Registered Rule"})

                lab = app.switch_environment("lab")
                self.assertEqual(lab["environment"]["id"], "lab")
                self.assertTrue(lab["environment"]["splunk_connected"])
                self.assertIn("splunk-lab.test", lab["environment"]["base_url"])

                with patch.dict(web.os.environ, {"SPLUNK_CLOUD_ES_URL": ""}, clear=False):
                    cloud = app.switch_environment("cloud-es")
                self.assertEqual(cloud["environment"]["id"], "cloud-es")
                self.assertTrue(cloud["environment"]["splunk_connected"])
                self.assertTrue(cloud["environment"]["base_url"].startswith("https://splunk-cloud.test"))
                self.assertEqual(cloud["environment"]["transport"], "powershell_cloud_es")
            finally:
                app.cleanup()

    def test_ad_hoc_job_keeps_environment_after_switch(self):
        with TemporaryDirectory() as directory:
            app = web.InvestigationWebApp(Path(directory), environment="local")
            try:
                job_id = app.stage_submission({
                    "evidence": "host=TEST01 alert=ok",
                    "source_name": "evidence.log",
                    "earliest": "-1h",
                    "latest": "now",
                })
                self.assertEqual(app.job_status(job_id)["environment"], "local")
                app.jobs[job_id].state = "running"
                app.switch_environment("lab")
                self.assertEqual(app.environment, "lab")
                self.assertEqual(app.job_status(job_id)["environment"], "local")
            finally:
                app.cleanup()

    def test_parses_api_token_usage_into_job_status(self):
        with TemporaryDirectory() as tmp:
            app = web.InvestigationWebApp(Path(tmp), environment="local")
            try:
                job_id = app.stage_submission({
                    "evidence": "host=TEST01 alert=ok",
                    "source_name": "evidence.log",
                    "earliest": "-1h",
                    "latest": "now",
                })
                app._emit_event(
                    app.jobs[job_id],
                    "[runner] Token usage (API): turn_in=4210 turn_out=312 turn_total=4522 session_in=8100 session_out=600 session_total=8700 calls=2 context_window=1048576",
                )
                usage = app.job_status(job_id)["token_usage"]
                self.assertEqual(usage["turn_in"], 4210)
                self.assertEqual(usage["turn_out"], 312)
                self.assertEqual(usage["session_total"], 8700)
                self.assertEqual(usage["calls"], 2)
                self.assertEqual(usage["context_window"], 1048576)
            finally:
                app.cleanup()

    def test_auto_triage_filters_new_urgency_and_dedupes_cooldown(self):
        with TemporaryDirectory() as tmp:
            app = web.InvestigationWebApp(Path(tmp), environment="lab")
            try:
                app._stop_event.set()
                app._auto_triage_wake.set()
                app.configure_auto_triage({
                    "enabled": True,
                    "interval_seconds": 300,
                    "min_urgency": "medium",
                    "cooldown_minutes": 30,
                    "max_per_hour": 10,
                    "model": "mock",
                })
                sample_notables = [
                    {"event_id": "evt-low", "status_label": "New", "urgency": "low", "search_name": "Rule A", "src_host": "host-1"},
                    {"event_id": "evt-closed", "status_label": "Closed", "urgency": "high", "search_name": "Rule A", "src_host": "host-1"},
                    {"event_id": "evt-med", "status_label": "New", "urgency": "medium", "search_name": "Rule A", "src_host": "host-1"},
                    {"event_id": "evt-dup", "status_label": "New", "urgency": "high", "search_name": "Rule A", "src_host": "host-1"},
                ]
                started_jobs = []
                with patch.object(app, "list_notables", return_value=sample_notables), \
                     patch.object(app, "start_job", side_effect=lambda jid, **kw: started_jobs.append((jid, kw))):
                    first_jid = app.run_auto_triage_tick()
                    self.assertIsNotNone(first_jid)
                    self.assertTrue(app.jobs[first_jid].auto_triaged)
                    self.assertEqual(len(started_jobs), 1)
                    # Mark finished, next tick should skip evt-dup due to (Rule A, host-1) cooldown
                    app.jobs[first_jid].state = "completed"
                    second_jid = app.run_auto_triage_tick()
                    self.assertIsNone(second_jid)
            finally:
                app.cleanup()

    def test_friendly_splunk_error_translates_tls_and_strips_powershell_noise(self):
        tls_err = (
            "Invoke-WebRequest : The underlying connection was closed: Could not establish trust "
            "relationship for the SSL/TLS secure channel.\nAt C:\\path\\Invoke-CloudEsSplunkRest.ps1:170\n"
            "+ CategoryInfo : InvalidOperation\n+ FullyQualifiedErrorId : WebCmdletWebResponseException"
        )
        friendly = web._friendly_splunk_error(tls_err)
        self.assertIn("Splunk TLS handshake failed", friendly)
        self.assertNotIn("CategoryInfo", friendly)

        other = web._friendly_splunk_error("Custom gateway error\n+ ~~~~~\n+ CategoryInfo : Foo")
        self.assertEqual(other, "Custom gateway error")

    def test_recent_runs_archive_unarchive_and_batch_delete(self):
        with TemporaryDirectory() as tmp:
            app = web.InvestigationWebApp(Path(tmp), environment="local")
            try:
                j1 = app.stage_submission({"evidence": "e1", "source_name": "a.log", "earliest": "-1h", "latest": "now"})
                j2 = app.stage_submission({"evidence": "e2", "source_name": "b.log", "earliest": "-1h", "latest": "now"})
                j3 = app.stage_submission({"evidence": "e3", "source_name": "c.log", "earliest": "-1h", "latest": "now"})
                app.jobs[j3].state = "running"

                app.set_job_archived(j1, archived=True)
                self.assertTrue(app.job_status(j1)["archived"])
                res_batch = app.batch_jobs_action([j1, j2], "archive")
                self.assertEqual(res_batch["updated"], 2)
                self.assertTrue(app.job_status(j2)["archived"])

                res_del = app.batch_jobs_action([j1, j2, j3], "delete")
                self.assertEqual(res_del["updated"], 2)
                self.assertEqual(res_del["skipped_running"], [j3])
                self.assertNotIn(j1, app.jobs)
                self.assertIn(j3, app.jobs)
            finally:
                app.cleanup()


if __name__ == "__main__":
    unittest.main()

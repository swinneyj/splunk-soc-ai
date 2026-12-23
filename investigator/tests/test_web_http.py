import importlib.util
import json
import sys
import threading
from http.client import HTTPConnection
from unittest.mock import patch
from http.server import ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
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
turn_spec = importlib.util.spec_from_file_location("investigation_turn_cli", ROOT / "investigation_turn_cli.py")
turn = importlib.util.module_from_spec(turn_spec)
sys.modules["investigation_turn_cli"] = turn
turn_spec.loader.exec_module(turn)
auto_spec = importlib.util.spec_from_file_location("autonomous_investigator", ROOT / "autonomous_investigator.py")
auto = importlib.util.module_from_spec(auto_spec)
sys.modules["autonomous_investigator"] = auto
auto_spec.loader.exec_module(auto)
web_spec = importlib.util.spec_from_file_location("web_app", ROOT / "web_app.py")
web = importlib.util.module_from_spec(web_spec)
sys.modules["web_app"] = web
web_spec.loader.exec_module(web)


class WebHttpTests(unittest.TestCase):
    def _start_server(self, app):
        web.Handler.app = app
        server = web.ReuseThreadingHTTPServer(("127.0.0.1", 0), web.Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        return server, thread

    def _stop_server(self, server, thread):
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)

    def test_start_endpoint_accepts_empty_post_body(self):
        with TemporaryDirectory() as directory:
            app = web.InvestigationWebApp(Path(directory))
            job_id = app.stage_notable({"event_id": "event-1", "search_name": "Registered Rule"})
            with patch.object(app, "start_job", return_value=app.jobs[job_id]) as start_job:
                server, thread = self._start_server(app)
                connection = HTTPConnection("127.0.0.1", server.server_port)
                try:
                    connection.request("POST", f"/api/submissions/{job_id}/start", body="")
                    response = connection.getresponse()
                    body = json.loads(response.read())
                finally:
                    connection.close()
                    self._stop_server(server, thread)
        self.assertEqual(response.status, 202)
        start_job.assert_called_once_with(job_id)
        self.assertEqual(body["state"], "review")

    def test_environment_switch_endpoint(self):
        with TemporaryDirectory() as directory:
            app = web.InvestigationWebApp(Path(directory), environment="local")
            server, thread = self._start_server(app)
            connection = HTTPConnection("127.0.0.1", server.server_port, timeout=10)
            try:
                connection.request("GET", "/api/environment")
                response = connection.getresponse()
                body = json.loads(response.read())
                self.assertEqual(response.status, 200)
                self.assertEqual(body["environment"]["id"], "local")
                with patch.dict(web.os.environ, {"SPLUNK_CLOUD_ES_URL": ""}, clear=False):
                    connection.request(
                        "POST",
                        "/api/environment",
                        body=json.dumps({"environment": "cloud-es"}),
                        headers={"Content-Type": "application/json"},
                    )
                    response = connection.getresponse()
                    body = json.loads(response.read())
                self.assertEqual(response.status, 200)
                self.assertEqual(body["environment"]["id"], "cloud-es")
                self.assertTrue(body["environment"]["base_url"].startswith("https://splunk-cloud.test"))
            finally:
                connection.close()
                self._stop_server(server, thread)
                app.cleanup()

    def test_health_and_sse_live_stream_end_to_end(self):
        with TemporaryDirectory() as directory:
            app = web.InvestigationWebApp(Path(directory))
            server, thread = self._start_server(app)
            conn = HTTPConnection("127.0.0.1", server.server_port, timeout=10)
            try:
                conn.request("GET", "/api/health")
                resp = conn.getresponse()
                health = json.loads(resp.read())
                self.assertEqual(resp.status, 200)
                self.assertEqual(health["status"], "ok")

                conn.request("GET", "/")
                page_resp = conn.getresponse()
                html = page_resp.read().decode("utf-8")
                self.assertEqual(page_resp.status, 200)
                self.assertIn("Investigation Console", html)
                self.assertIn("EventSource", html)

                with patch.dict(web.os.environ, {"SPLUNK_INVESTIGATOR_PLAYBOOK_ROOT": ""}, clear=False):
                    conn.request("GET", "/api/sop?rule=Endpoint%20-%20Suspicious%20LotL%20Process%20Outbound%20Connection%20-%20Rule")
                    sop_resp = conn.getresponse()
                    sop_data = json.loads(sop_resp.read())
                self.assertEqual(sop_resp.status, 200)
                self.assertTrue(sop_data["sop_found"])

                # Stage a job and feed a real tiny Python subprocess so SSE streams real stdout
                job_id = app.stage_submission({
                    "evidence": "host=WKS-TEST-0120 alert=test",
                    "source_name": "sample.log",
                    "earliest": "-1h",
                    "latest": "now",
                })
                real_script = Path(directory) / "autonomous_investigator.py"
                real_script.write_text(
                    "import sys, time\n"
                    "print('[runner] Starting autonomous investigator', flush=True)\n"
                    "print('=== SEARCH: live-check ===', flush=True)\n"
                    "print('SPL: index=Windows EventCode=3', flush=True)\n"
                    "print('Results: 1 (0.1s)', flush=True)\n"
                    "print('=== AUTONOMOUS CONCLUSION ===', flush=True)\n"
                    "print('Final report: /tmp/mock-report.json', flush=True)\n",
                    encoding="utf-8",
                )
                conn.request("POST", f"/api/submissions/{job_id}/start", body=json.dumps({"live": True}), headers={"Content-Type": "application/json"})
                start_resp = conn.getresponse()
                self.assertEqual(start_resp.status, 202)
                start_resp.read()

                sse_conn = HTTPConnection("127.0.0.1", server.server_port, timeout=10)
                try:
                    sse_conn.request("GET", f"/api/submissions/{job_id}/events")
                    sse_resp = sse_conn.getresponse()
                    self.assertEqual(sse_resp.status, 200)
                    self.assertIn("text/event-stream", sse_resp.getheader("Content-Type", ""))
                    stream_body = sse_resp.read().decode("utf-8")
                finally:
                    sse_conn.close()
            finally:
                conn.close()
                self._stop_server(server, thread)
                app.cleanup()

        self.assertIn("event: line", stream_body)
        self.assertIn("=== SEARCH: live-check ===", stream_body)
        self.assertIn("event: done", stream_body)
        self.assertIn('"state": "completed"', stream_body)

    def test_cancel_endpoint_stops_running_process(self):
        with TemporaryDirectory() as directory:
            app = web.InvestigationWebApp(Path(directory))
            job_id = app.stage_submission({
                "evidence": "host=WKS-TEST-0120 alert=slow",
                "source_name": "slow.log",
                "earliest": "-1h",
                "latest": "now",
            })
            slow_script = Path(directory) / "autonomous_investigator.py"
            slow_script.write_text(
                "import time\n"
                "print('[runner] Running slow step', flush=True)\n"
                "time.sleep(30)\n",
                encoding="utf-8",
            )
            server, thread = self._start_server(app)
            conn = HTTPConnection("127.0.0.1", server.server_port, timeout=10)
            try:
                conn.request("POST", f"/api/submissions/{job_id}/start", body="")
                r1 = conn.getresponse()
                self.assertEqual(r1.status, 202)
                r1.read()

                conn.request("POST", f"/api/submissions/{job_id}/cancel", body="")
                r2 = conn.getresponse()
                self.assertEqual(r2.status, 202)
                r2.read()

                # Wait briefly for collector thread to persist the cancelled state cleanly.
                for _ in range(50):
                    if app.job_status(job_id)["state"] == "cancelled":
                        break
                    web.time.sleep(0.05)
                self.assertEqual(app.job_status(job_id)["state"], "cancelled")
            finally:
                conn.close()
                self._stop_server(server, thread)
                app.cleanup()
                app.cleanup()
            self.assertTrue(app.jobs[job_id].cancel_requested)

    def test_recent_runs_http_restart_persistence_and_delete_endpoint(self):
        with TemporaryDirectory() as directory:
            workspace = Path(directory)
            db_path = workspace / "splunk_investigations_lab.sqlite3"
            real_script = workspace / "autonomous_investigator.py"
            real_script.write_text(
                "print('[runner] Starting autonomous investigator', flush=True)\n"
                "print('=== AUTONOMOUS CONCLUSION ===', flush=True)\n"
                "print('Final report: /tmp/lab-persisted-report.json', flush=True)\n",
                encoding="utf-8",
            )
            with patch.dict(web.os.environ, {"SPLUNK_INVESTIGATOR_SQLITE": str(db_path)}):
                app1 = web.InvestigationWebApp(workspace, environment="lab")
                server1, thread1 = self._start_server(app1)
                conn1 = HTTPConnection("127.0.0.1", server1.server_port, timeout=10)
                try:
                    conn1.request(
                        "POST",
                        "/api/submissions",
                        body=json.dumps({
                            "evidence": "host=Lab01 alert=inactive",
                            "source_name": "inactive.log",
                            "earliest": "-1h",
                            "latest": "now",
                        }),
                        headers={"Content-Type": "application/json"},
                    )
                    stage_resp = conn1.getresponse()
                    self.assertEqual(stage_resp.status, 201)
                    job_id = json.loads(stage_resp.read())["id"]

                    conn1.request("POST", f"/api/submissions/{job_id}/start", body="")
                    start_resp = conn1.getresponse()
                    self.assertEqual(start_resp.status, 202)
                    start_resp.read()

                    # Wait for completion via SSE stream so persistence has completed cleanly.
                    sse_conn = HTTPConnection("127.0.0.1", server1.server_port, timeout=10)
                    try:
                        sse_conn.request("GET", f"/api/submissions/{job_id}/events")
                        sse_resp = sse_conn.getresponse()
                        self.assertEqual(sse_resp.status, 200)
                        sse_resp.read()
                    finally:
                        sse_conn.close()
                finally:
                    conn1.close()
                    self._stop_server(server1, thread1)
                    app1.cleanup()

                # Full web-app restart against the same SQLite database.
                app2 = web.InvestigationWebApp(workspace, environment="lab")
                server2, thread2 = self._start_server(app2)
                conn2 = HTTPConnection("127.0.0.1", server2.server_port, timeout=10)
                try:
                    conn2.request("GET", "/")
                    html_resp = conn2.getresponse()
                    html = html_resp.read().decode("utf-8")
                    self.assertEqual(html_resp.status, 200)
                    self.assertIn("delete-run", html)
                    self.assertIn("method: 'DELETE'", html)

                    conn2.request("GET", "/api/submissions")
                    list_resp = conn2.getresponse()
                    self.assertEqual(list_resp.status, 200)
                    jobs = json.loads(list_resp.read())["jobs"]
                    self.assertEqual(len(jobs), 1)
                    self.assertEqual(jobs[0]["id"], job_id)
                    self.assertEqual(jobs[0]["state"], "completed")

                    conn2.request("GET", f"/api/submissions/{job_id}")
                    detail_resp = conn2.getresponse()
                    self.assertEqual(detail_resp.status, 200)
                    detail = json.loads(detail_resp.read())
                    self.assertEqual(detail["report_path"], "/tmp/lab-persisted-report.json")
                    self.assertTrue(detail["events"])

                    # Delete via API DELETE /api/submissions/<id>.
                    conn2.request("DELETE", f"/api/submissions/{job_id}")
                    del_resp = conn2.getresponse()
                    self.assertEqual(del_resp.status, 200)
                    self.assertEqual(json.loads(del_resp.read())["deleted"], job_id)

                    # Deleting again returns 404.
                    conn2.request("DELETE", f"/api/submissions/{job_id}")
                    del_missing = conn2.getresponse()
                    self.assertEqual(del_missing.status, 404)
                    del_missing.read()
                finally:
                    conn2.close()
                    self._stop_server(server2, thread2)
                    app2.cleanup()

                # Third restart confirms deletion persisted in SQLite.
                app3 = web.InvestigationWebApp(workspace, environment="lab")
                try:
                    self.assertEqual(app3.list_jobs(), [])
                finally:
                    app3.cleanup()

    def test_delete_endpoint_returns_conflict_for_running_job(self):
        with TemporaryDirectory() as directory:
            workspace = Path(directory)
            db_path = workspace / "splunk_investigations_lab.sqlite3"
            with patch.dict(web.os.environ, {"SPLUNK_INVESTIGATOR_SQLITE": str(db_path)}):
                app = web.InvestigationWebApp(workspace, environment="lab")
                job_id = app.stage_notable({"event_id": "lab-busy-1", "search_name": "Busy Rule"})
                with app.lock:
                    app.jobs[job_id].state = "running"
                server, thread = self._start_server(app)
                conn = HTTPConnection("127.0.0.1", server.server_port, timeout=10)
                try:
                    conn.request("DELETE", f"/api/submissions/{job_id}")
                    resp = conn.getresponse()
                    body = json.loads(resp.read())
                    self.assertEqual(resp.status, 409)
                    self.assertIn("Stop the running investigation", body["error"])
                finally:
                    conn.close()
                    self._stop_server(server, thread)
                    app.cleanup()

    def test_redact_endpoint_masks_identifiers_and_runs_audit(self):
        with TemporaryDirectory() as directory:
            app = web.InvestigationWebApp(Path(directory))
            server, thread = self._start_server(app)
            conn = HTTPConnection("127.0.0.1", server.server_port, timeout=10)
            try:
                conn.request(
                    "POST",
                    "/api/redact",
                    body=json.dumps({"text": "user=CORP\\jdoe host=srv-01.corp.example.com ip=10.1.2.3"}),
                    headers={"Content-Type": "application/json"},
                )
                resp = conn.getresponse()
                body = json.loads(resp.read())
                self.assertEqual(resp.status, 200)
                self.assertNotIn("jdoe", body["redacted_text"])
                self.assertNotIn("srv-01.corp.example.com", body["redacted_text"])
                self.assertNotIn("10.1.2.3", body["redacted_text"])
                self.assertGreaterEqual(body["token_count"], 3)
                self.assertEqual(body["audit_findings"], [])
            finally:
                conn.close()
                self._stop_server(server, thread)
                app.cleanup()


if __name__ == "__main__":
    unittest.main()

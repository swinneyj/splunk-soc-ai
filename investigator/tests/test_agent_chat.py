from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from agent_chat import AgentChatManager, _is_safe_readonly_spl


class AgentChatTests(unittest.TestCase):
    def test_blocks_unbounded_and_mutating_spl(self):
        self.assertFalse(_is_safe_readonly_spl("index=* | head 10")[0])
        self.assertFalse(_is_safe_readonly_spl("index=notable | delete")[0])
        self.assertFalse(_is_safe_readonly_spl("index=notable | outputlookup foo.csv")[0])
        self.assertTrue(_is_safe_readonly_spl("index=notable | stats count by search_name")[0])

    def test_tool_loop_spawns_investigation_and_persists_tasks(self):
        staged: list[dict] = []
        started: list[str] = []

        class _FakeProvider:
            def __init__(self):
                self.calls = 0

            def complete_json(self, system: str, user: str):
                self.calls += 1
                if self.calls == 1:
                    return {"type": "tool", "tool": "list_notables", "args": {"status": "open"}, "note": "Checking queue"}
                if self.calls == 2:
                    return {"type": "tool", "tool": "start_investigation", "args": {"event_id": "evt-42"}, "note": "Starting triage"}
                return {"type": "reply", "message": "Spawned an investigation for evt-42."}

        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "agent_chat.sqlite3"
            mgr = AgentChatManager(
                db,
                list_notables_fn=lambda status="open": [
                    {"event_id": "evt-42", "search_name": "Test Rule", "urgency": "high", "src_host": "app01.corp.internal"}
                ],
                stage_notable_fn=lambda row: (staged.append(row) or "job-abc"),
                start_job_fn=lambda jid, model="", live=True: (started.append(jid) or {"id": jid, "state": "running"}),
                job_status_fn=lambda jid: {"id": jid, "state": "completed", "elapsed_seconds": 42, "assessment": {"verdict": "False Positive", "recommended_disposition": "Resolved"}},
            )
            thread = mgr.create_thread("Triage high urgency")
            out = mgr.send_message(thread["id"], "Please investigate the open high urgency alert", provider=_FakeProvider())
            self.assertEqual(out["reply"]["content"], "Spawned an investigation for evt-42.")
            self.assertEqual(len(out["tool_calls"]), 2)
            self.assertEqual(started, ["job-abc"])
            self.assertEqual(len(staged), 1)

            # Re-open from SQLite to confirm persistence + live status merge
            reloaded = AgentChatManager(
                db,
                job_status_fn=lambda jid: {"id": jid, "state": "completed", "elapsed_seconds": 42, "assessment": {"verdict": "False Positive", "recommended_disposition": "Resolved"}},
            )
            self.assertEqual(len(reloaded.get_messages(thread["id"])), 2)
            tasks = reloaded.list_tasks()
            triage_tasks = [t for t in tasks if t["job_id"] == "job-abc"]
            self.assertEqual(len(triage_tasks), 1)
            self.assertEqual(triage_tasks[0]["status"], "completed")
            self.assertIn("False Positive", triage_tasks[0]["summary"])

    def test_tool_step_cap_prevents_infinite_loop(self):
        class _LoopProvider:
            def complete_json(self, system: str, user: str):
                return {"type": "tool", "tool": "list_recent_runs", "args": {"limit": 5}}

        with tempfile.TemporaryDirectory() as tmp:
            mgr = AgentChatManager(Path(tmp) / "agent_chat.sqlite3", list_jobs_fn=lambda: [])
            out = mgr.send_message("", "loop forever", tools_mode="on", provider=_LoopProvider())
            self.assertEqual(len(out["tool_calls"]), 5)
            self.assertIn("maximum tool steps", out["reply"]["content"].lower())

    def test_write_actions_require_explicit_approval(self):
        applied_notables: list[dict] = []
        applied_rules: list[dict] = []

        class _WriteProposalProvider:
            def __init__(self):
                self.step = 0

            def complete_json(self, system: str, user: str):
                self.step += 1
                if self.step == 1:
                    return {
                        "type": "tool",
                        "tool": "propose_notable_update",
                        "args": {"event_id": "evt-7", "status": "Resolved", "comment": "False positive"},
                    }
                if self.step == 2:
                    return {
                        "type": "tool",
                        "tool": "propose_rule_update",
                        "args": {"search_name": "Test Rule", "proposed_search": "index=nix UID=splunk", "rationale": "Fix PID reuse"},
                    }
                return {"type": "reply", "message": "Queued both updates for your approval."}

        with tempfile.TemporaryDirectory() as tmp:
            mgr = AgentChatManager(
                Path(tmp) / "agent_chat.sqlite3",
                update_notable_fn=lambda **kw: (applied_notables.append(kw) or {"ok": True}),
                apply_rule_update_fn=lambda **kw: (applied_rules.append(kw) or {"ok": True}),
            )
            mgr.send_message(
                "",
                "Close evt-7 and tune Test Rule",
                enabled_tools=["propose_notable_update", "propose_rule_update"],
                provider=_WriteProposalProvider(),
            )
            # Nothing executes before analyst approval
            self.assertEqual(applied_notables, [])
            self.assertEqual(applied_rules, [])
            tasks = mgr.list_tasks()
            pending = [t for t in tasks if t["status"] == "pending_approval"]
            self.assertEqual(len(pending), 2)
            self.assertTrue(any(t["role"] == "manager" for t in tasks))

            notable_task = next(t for t in pending if t["task_type"] == "approval_notable_update")
            rule_task = next(t for t in pending if t["task_type"] == "approval_rule_update")
            mgr.decide_task(notable_task["id"], "approve")
            mgr.decide_task(rule_task["id"], "reject")

            self.assertEqual(len(applied_notables), 1)
            self.assertEqual(applied_notables[0]["event_id"], "evt-7")
            self.assertEqual(applied_rules, [])

    def test_casual_chat_skips_tools_and_accepts_alternate_reply_keys(self):
        seen_prompts: list[str] = []

        class _ChatProvider:
            def complete_json(self, system: str, user: str):
                seen_prompts.append(system)
                return {"response": "Doing great! How can I help?"}

        with tempfile.TemporaryDirectory() as tmp:
            mgr = AgentChatManager(Path(tmp) / "agent_chat.sqlite3")
            out = mgr.send_message("", "hi how are you?", tools_mode="auto", provider=_ChatProvider())
            self.assertFalse(out["tools_enabled"])
            self.assertEqual(out["reply"]["content"], "Doing great! How can I help?")
            self.assertNotIn("Available tools:", seen_prompts[0])

    def test_worker_model_forwarded_to_spawned_investigation(self):
        started_models: list[str] = []

        class _SpawnProvider:
            def __init__(self):
                self.n = 0

            def complete_json(self, system: str, user: str):
                self.n += 1
                if self.n == 1:
                    return {"type": "tool", "tool": "start_investigation", "args": {"event_id": "evt-9"}}
                return {"reply": "Delegated to worker model."}

        with tempfile.TemporaryDirectory() as tmp:
            mgr = AgentChatManager(
                Path(tmp) / "agent_chat.sqlite3",
                list_notables_fn=lambda status="all": [{"event_id": "evt-9", "search_name": "Worker Rule"}],
                stage_notable_fn=lambda row: "job-w1",
                start_job_fn=lambda jid, model="", live=True: (started_models.append(model) or {"id": jid}),
            )
            out = mgr.send_message(
                "",
                "Please investigate evt-9",
                model="gemini-4-neon",
                worker_model="gemini-4-hydrogen",
                tools_mode="auto",
                provider=_SpawnProvider(),
            )
            self.assertTrue(out["tools_enabled"])
            self.assertEqual(started_models, ["gemini-4-hydrogen"])

    def test_formats_unexpected_json_reply_shapes_instead_of_failing(self):
        class _CapabilitiesProvider:
            def complete_json(self, system: str, user: str):
                return {"capabilities": ["List notables", "Run bounded SPL"], "note": "All writes need approval."}

        with tempfile.TemporaryDirectory() as tmp:
            mgr = AgentChatManager(Path(tmp) / "agent_chat.sqlite3")
            out = mgr.send_message("", "What can you do?", tools_mode="auto", provider=_CapabilitiesProvider())
            self.assertIn("List notables", out["reply"]["content"])
            self.assertIn("All writes need approval.", out["reply"]["content"])

    def test_manager_spawns_findings_analyst_and_triage_hierarchy(self):
        captured_prompts: list[str] = []

        class _ManagerProvider:
            def __init__(self):
                self.n = 0

            def complete_json(self, system: str, user: str):
                if "Findings Analyst SOC sub-agent" in system:
                    captured_prompts.append(user)
                    return {"summary": "2 of 2 alerts are PID-reuse false positives; prioritize tuning Rule A."}
                self.n += 1
                if self.n == 1:
                    return {
                        "type": "tool",
                        "tool": "spawn_agent",
                        "args": {"role": "analyst", "instruction": "Cluster recent false positives"},
                    }
                if self.n == 2:
                    return {
                        "type": "tool",
                        "tool": "spawn_agent",
                        "args": {"role": "triage", "ref_id": "evt-55", "instruction": "Triage alert"},
                    }
                return {"reply": "Manager dispatched Findings Analyst and Triage Investigator."}

        with tempfile.TemporaryDirectory() as tmp:
            mgr = AgentChatManager(
                Path(tmp) / "agent_chat.sqlite3",
                list_jobs_fn=lambda: [
                    {"id": "j1", "state": "completed", "label": "Rule A", "assessment": {"verdict": "False Positive", "verdict_summary": "PID reuse on secret-host-01.corp.internal"}},
                    {"id": "j2", "state": "completed", "label": "Rule A", "assessment": {"verdict": "False Positive", "verdict_summary": "PID reuse on secret-host-02.corp.internal"}},
                ],
                list_notables_fn=lambda status="all": [{"event_id": "evt-55", "search_name": "Rule B"}],
                stage_notable_fn=lambda row: "job-t55",
                start_job_fn=lambda jid, model="", live=True: {"id": jid, "state": "running"},
            )
            out = mgr.send_message(
                "",
                "Analyze recent findings and investigate evt-55",
                model="gemini-4-neon",
                worker_model="gemini-4-hydrogen",
                provider=_ManagerProvider(),
                run_specialists_async=False,
            )
            self.assertEqual(len(out["tool_calls"]), 2)
            # Verify raw hostnames were redacted before hitting the Findings Analyst LLM
            self.assertEqual(len(captured_prompts), 1)
            self.assertNotIn("secret-host-01.corp.internal", captured_prompts[0])
            tasks = mgr.list_tasks()
            mgr_task = next(t for t in tasks if t["role"] == "manager")
            analyst_task = next(t for t in tasks if t["role"] == "analyst")
            triage_task = next(t for t in tasks if t["role"] == "triage")
            self.assertEqual(analyst_task["parent_task_id"], mgr_task["id"])
            self.assertEqual(triage_task["parent_task_id"], mgr_task["id"])
            self.assertEqual(analyst_task["status"], "completed")
            self.assertIn("PID-reuse", analyst_task["summary"])
            self.assertEqual(triage_task["job_id"], "job-t55")

    def test_auto_title_archive_and_delete_threads(self):
        class _EchoProvider:
            def complete_json(self, system: str, user: str):
                return {"reply": "ok"}

        with tempfile.TemporaryDirectory() as tmp:
            mgr = AgentChatManager(Path(tmp) / "agent_chat.sqlite3")
            t = mgr.create_thread("New SOC Chat")
            # Pure greeting keeps placeholder title
            mgr.send_message(t["id"], "hi how are you?", provider=_EchoProvider())
            self.assertEqual(mgr.list_threads()[0]["title"], "New SOC Chat")
            # First real SOC prompt auto-titles the chat
            mgr.send_message(t["id"], "Please analyze recent Splunkd false positives", provider=_EchoProvider())
            title = mgr.list_threads()[0]["title"]
            self.assertNotEqual(title, "New SOC Chat")
            self.assertIn("Splunkd", title)

            # Archive hides from default list, shown when include_archived=True
            mgr.archive_thread(t["id"], True)
            self.assertEqual(mgr.list_threads(), [])
            self.assertEqual(len(mgr.list_threads(include_archived=True)), 1)
            self.assertTrue(mgr.list_threads(include_archived=True)[0]["archived"])

            # Unarchive restores
            mgr.archive_thread(t["id"], False)
            self.assertEqual(len(mgr.list_threads()), 1)

            # Delete removes thread and messages
            mgr.delete_thread(t["id"])
            self.assertEqual(mgr.list_threads(include_archived=True), [])
            self.assertEqual(mgr.get_messages(t["id"]), [])

    def test_list_agents_tool_returns_soc_roles(self):
        class _ListAgentsProvider:
            def __init__(self):
                self.n = 0

            def complete_json(self, system: str, user: str):
                self.n += 1
                if self.n == 1:
                    return {"type": "tool", "tool": "list_agents", "args": {}}
                return {"reply": "You have manager, analyst, triage, tuning, cve_hunt, and hygiene agents."}

        with tempfile.TemporaryDirectory() as tmp:
            mgr = AgentChatManager(Path(tmp) / "agent_chat.sqlite3")
            out = mgr.send_message("", "can you list out what agents I have?", provider=_ListAgentsProvider())
            self.assertEqual(out["tool_calls"][0]["tool"], "list_agents")
            self.assertIn("analyst", out["reply"]["content"])

    def test_granular_enabled_tools_debloat_prompt_and_track_tokens(self):
        seen_systems: list[str] = []

        class _MeteredProvider:
            context_window = 100_000

            def __init__(self):
                self.last_usage = None
                self.n = 0

            def complete_json(self, system: str, user: str):
                seen_systems.append(system)
                self.n += 1
                self.last_usage = {"prompt_tokens": 120, "completion_tokens": 30, "total_tokens": 150}
                if self.n == 1:
                    # Attempt a disabled tool; manager must block it
                    return {"type": "tool", "tool": "search_splunk", "args": {"spl": "index=notable"}}
                return {"reply": "search_splunk was disabled."}

        with tempfile.TemporaryDirectory() as tmp:
            mgr = AgentChatManager(Path(tmp) / "agent_chat.sqlite3")
            out = mgr.send_message(
                "",
                "search splunk for notable alerts",
                tools_mode="on",
                enabled_tools=["list_notables"],
                provider=_MeteredProvider(),
            )
            self.assertIn("list_notables", seen_systems[0])
            self.assertNotIn("search_splunk", seen_systems[0])
            self.assertNotIn("propose_rule_update", seen_systems[0])
            self.assertEqual(out["usage"]["turn_in"], 240)
            self.assertEqual(out["usage"]["turn_out"], 60)
            self.assertEqual(out["usage"]["session_total"], 300)
            self.assertEqual(out["usage"]["calls"], 2)
            self.assertEqual(out["usage"]["context_window"], 100_000)
            self.assertEqual(mgr.get_thread_usage(out["thread_id"])["total_tokens"], 300)

    def test_direct_spawn_fast_path_executes_without_llm_call(self):
        hunted: list[str] = []

        with tempfile.TemporaryDirectory() as tmp:
            mgr = AgentChatManager(
                Path(tmp) / "agent_chat.sqlite3",
                investigate_cve_fn=lambda cve_id, opts: (hunted.append(cve_id) or {"summary": f"Checked {cve_id}"}),
            )
            out = mgr.send_message(
                "",
                "Spawn a cve_hunt agent for CVE-2026-66240",
                enabled_tools=["spawn_agent"],
                run_specialists_async=False,
            )
            self.assertEqual(hunted, ["CVE-2026-66240"])
            self.assertEqual(out["tool_calls"][0]["tool"], "spawn_agent")
            self.assertEqual(out["model_used"], "direct-dispatch")
            self.assertIn("CVE-2026-66240", out["reply"]["content"])

    def test_delete_and_clear_finished_tasks(self):
        with tempfile.TemporaryDirectory() as tmp:
            mgr = AgentChatManager(Path(tmp) / "agent_chat.sqlite3")
            mgr_t = mgr.record_task(thread_id=None, task_type="manager_goal", title="M", status="completed", role="manager")
            mgr.record_task(thread_id=None, task_type="agent_cve_hunt", title="C1", status="failed", role="cve_hunt", parent_task_id=mgr_t["id"])
            running_t = mgr.record_task(thread_id=None, task_type="agent_triage", title="R1", status="running", role="triage")
            mgr.clear_finished_tasks()
            remaining = mgr.list_tasks()
            self.assertEqual([t["id"] for t in remaining], [running_t["id"]])
            mgr.delete_task(running_t["id"])
            self.assertEqual(mgr.list_tasks(), [])


if __name__ == "__main__":
    unittest.main()

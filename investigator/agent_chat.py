"""Redacted multi-turn Agent Chat orchestrator with bounded read-only Splunk tools and task tracking."""
from __future__ import annotations

import json
import os
import re
import sqlite3
import threading
import time
import uuid
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

MAX_TOOL_STEPS = 5
MAX_SPLUNK_ROWS = 50
_BLOCKED_SPL_RE = re.compile(
    r"(?i)(?:\bindex\s*=\s*\*|\|\s*(?:delete|collect|outputlookup|outputcsv|sendemail|script|runshel|rest\s+[^|]*\bpost\b))",
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _parse_json_object(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    if not isinstance(raw, str):
        return {}
    text = raw.strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*|\s*```$", "", text, flags=re.IGNORECASE | re.DOTALL).strip()
    try:
        parsed = json.loads(text)
        return parsed if isinstance(parsed, dict) else {}
    except json.JSONDecodeError:
        match = re.search(r"\{.*\}", text, flags=re.DOTALL)
        if not match:
            return {}
        try:
            parsed = json.loads(match.group(0))
            return parsed if isinstance(parsed, dict) else {}
        except json.JSONDecodeError:
            return {}


def _is_safe_readonly_spl(spl: str) -> tuple[bool, str]:
    clean = (spl or "").strip()
    if not clean:
        return False, "SPL query is empty."
    if _BLOCKED_SPL_RE.search(clean):
        return False, "Query rejected: unbounded index=* or mutating commands are prohibited."
    return True, ""


_TOOL_INTENT_RE = re.compile(
    r"(?i)\b(notables?|alerts?|splunk|spl|index=|sourcetype=|query|search\w*|investigat\w*|triage\w*|runs?|jobs?|rules?|tun(?:e|ing)|close|assign|update|approve|sub-?tasks?|spawn|agents?|cves?|hosts?|users?|ip)\b"
)


def _needs_tools(text: str) -> bool:
    return bool(_TOOL_INTENT_RE.search(text or ""))


CHAT_SYSTEM_PROMPT = (
    "You are the SOC Assistant inside Splunk Evidence Investigator. "
    "All sensitive identifiers are redacted with placeholders (e.g. [HOST_1], [USER_1], [IP_1]). "
    "Preserve placeholders verbatim. "
    'Respond ONLY with a valid JSON object: {"type":"reply","message":"concise helpful answer"}.'
)


def _format_value_as_text(val: Any) -> str:
    if isinstance(val, str):
        return val.strip()
    if isinstance(val, list):
        parts = [_format_value_as_text(x) for x in val]
        parts = [p for p in parts if p]
        if not parts:
            return ""
        return "\n".join(f"- {p}" for p in parts) if len(parts) > 1 else parts[0]
    if isinstance(val, dict):
        lines = []
        for k, v in val.items():
            if k in {"type", "role"}:
                continue
            rendered = _format_value_as_text(v)
            if rendered:
                lines.append(f"**{k}**: {rendered}")
        return "\n".join(lines)
    return str(val).strip() if val is not None else ""


def _extract_reply_text(decision: dict[str, Any], raw: Any) -> str:
    for key in (
        "message", "reply", "answer", "response", "content", "text", "output",
        "summary", "explanation", "assistant", "body",
    ):
        val = decision.get(key)
        rendered = _format_value_as_text(val)
        if rendered:
            return rendered
    if decision:
        formatted = _format_value_as_text(decision)
        if formatted:
            print(f"[agent] formatted unexpected reply keys={sorted(str(k) for k in decision.keys())}", flush=True)
            return formatted
    if isinstance(raw, str) and raw.strip():
        return raw.strip()
    return ""


def _resolve_provider(model: str = "", explicit_provider: Any | None = None) -> Any | None:
    if explicit_provider is not None:
        return explicit_provider
    if model == "mock":
        return None
    from llm.api_gateway import ApiGatewayConfig, ApiGatewayProvider, api_gateway_configured
    from llm.gemini import GeminiConfig, GeminiProvider, api_key_configured

    explicit = (os.environ.get("INVESTIGATOR_LLM_PROVIDER") or "").strip().lower()
    if api_gateway_configured() and explicit in {"", "api_gateway"}:
        cfg = ApiGatewayConfig.from_env()
        if model and model != "mock":
            cfg = replace(cfg, model=model)
        return ApiGatewayProvider(cfg)
    if api_key_configured() and explicit in {"", "gemini"}:
        cfg = GeminiConfig.from_env()
        if model and model != "mock":
            cfg = replace(cfg, model=model)
        return GeminiProvider(cfg)
    return None


SYSTEM_PROMPT = (
    "You are the SOC Orchestrator Agent inside Splunk Evidence Investigator.\n"
    "You help analysts triage notables, run bounded read-only Splunk searches, draft rule tunes, "
    "and spawn background investigations.\n"
    "All sensitive identifiers in prompts and tool outputs are redacted with placeholders "
    "(e.g. [HOST_1], [USER_1], [IP_1]). Preserve placeholders verbatim.\n\n"
    "Available tools:\n"
    '1. {"tool":"list_notables","args":{"status":"open"|"closed"|"all"}}\n'
    '2. {"tool":"list_recent_runs","args":{"limit":10}}\n'
    '3. {"tool":"get_job_summary","args":{"job_id":"<id>"}}\n'
    '4. {"tool":"start_investigation","args":{"event_id":"<event_id>","model":"<optional>"}}\n'
    '5. {"tool":"search_splunk","args":{"spl":"<bounded readonly SPL>","earliest":"-24h","latest":"now","max_rows":25}}\n'
    '6. {"tool":"suggest_rule_tune","args":{"search_name":"<exact rule name>","tuning_recommendation":"<text>"}}\n'
    '7. {"tool":"propose_notable_update","args":{"event_id":"<event_id>","owner":"<optional>","status":"<optional>","disposition":"<optional>","comment":"<optional>"}}\n'
    '8. {"tool":"propose_rule_update","args":{"search_name":"<exact rule name>","proposed_search":"<optional full SPL>","proposed_drilldown":"<optional full SPL>","rationale":"<why>"}}\n\n'
    "Respond ONLY with a valid JSON object matching ONE of these two schemas:\n"
    '- To call a tool: {"type":"tool","tool":"<name>","args":{...},"note":"short progress note"}\n'
    '- To answer the analyst: {"type":"reply","message":"concise markdown answer"}\n'
    "Never suggest index=* or mutating SPL. Write actions (notable update / rule update) are ALWAYS queued "
    "for explicit analyst approval and never execute immediately."
)


class AgentChatManager:
    """SQLite-backed chat threads, redacted tool-calling loop, and spawned agent task registry."""

    def __init__(
        self,
        db_path: Path,
        *,
        list_notables_fn: Callable[..., list[dict[str, Any]]] | None = None,
        list_jobs_fn: Callable[[], list[dict[str, Any]]] | None = None,
        job_status_fn: Callable[[str], dict[str, Any] | None] | None = None,
        stage_notable_fn: Callable[[dict[str, Any]], str] | None = None,
        start_job_fn: Callable[..., dict[str, Any]] | None = None,
        suggest_tune_fn: Callable[..., dict[str, Any]] | None = None,
        search_splunk_fn: Callable[..., list[dict[str, Any]]] | None = None,
        update_notable_fn: Callable[..., dict[str, Any]] | None = None,
        apply_rule_update_fn: Callable[..., dict[str, Any]] | None = None,
    ) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._list_notables = list_notables_fn
        self._list_jobs = list_jobs_fn
        self._job_status = job_status_fn
        self._stage_notable = stage_notable_fn
        self._start_job = start_job_fn
        self._suggest_tune = suggest_tune_fn
        self._search_splunk = search_splunk_fn
        self._update_notable = update_notable_fn
        self._apply_rule_update = apply_rule_update_fn
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=15)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS agent_threads (
                    id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS agent_messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    thread_id TEXT NOT NULL,
                    role TEXT NOT NULL,
                    content TEXT NOT NULL,
                    tool_calls_json TEXT NOT NULL DEFAULT '[]',
                    created_at TEXT NOT NULL,
                    FOREIGN KEY(thread_id) REFERENCES agent_threads(id) ON DELETE CASCADE
                );
                CREATE TABLE IF NOT EXISTS agent_tasks (
                    id TEXT PRIMARY KEY,
                    thread_id TEXT,
                    task_type TEXT NOT NULL,
                    title TEXT NOT NULL,
                    status TEXT NOT NULL,
                    job_id TEXT,
                    summary TEXT NOT NULL DEFAULT '',
                    approval_payload_json TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                """
            )
            # Upgrade older DB files cleanly if the column is missing.
            cols = {row[1] for row in conn.execute("PRAGMA table_info(agent_tasks)").fetchall()}
            if "approval_payload_json" not in cols:
                conn.execute("ALTER TABLE agent_tasks ADD COLUMN approval_payload_json TEXT NOT NULL DEFAULT ''")
            conn.commit()

    def create_thread(self, title: str = "New SOC Chat") -> dict[str, Any]:
        tid = uuid.uuid4().hex[:12]
        now = _utc_now()
        clean_title = (title or "New SOC Chat").strip()[:120]
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO agent_threads (id, title, created_at, updated_at) VALUES (?, ?, ?, ?)",
                (tid, clean_title, now, now),
            )
            conn.commit()
        return {"id": tid, "title": clean_title, "created_at": now, "updated_at": now}

    def list_threads(self) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT id, title, created_at, updated_at FROM agent_threads ORDER BY updated_at DESC LIMIT 50"
            ).fetchall()
        return [dict(r) for r in rows]

    def get_messages(self, thread_id: str) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT id, thread_id, role, content, tool_calls_json, created_at "
                "FROM agent_messages WHERE thread_id = ? ORDER BY id ASC",
                (thread_id,),
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            item = dict(r)
            try:
                item["tool_calls"] = json.loads(item.pop("tool_calls_json") or "[]")
            except json.JSONDecodeError:
                item["tool_calls"] = []
            out.append(item)
        return out

    def _append_message(
        self, thread_id: str, role: str, content: str, tool_calls: list[dict[str, Any]] | None = None
    ) -> dict[str, Any]:
        now = _utc_now()
        tc_json = json.dumps(tool_calls or [], default=str)
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "INSERT INTO agent_messages (thread_id, role, content, tool_calls_json, created_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (thread_id, role, content, tc_json, now),
            )
            conn.execute(
                "UPDATE agent_threads SET updated_at = ? WHERE id = ?",
                (now, thread_id),
            )
            conn.commit()
            msg_id = cur.lastrowid
        return {
            "id": msg_id,
            "thread_id": thread_id,
            "role": role,
            "content": content,
            "tool_calls": tool_calls or [],
            "created_at": now,
        }

    def record_task(
        self,
        *,
        thread_id: str | None,
        task_type: str,
        title: str,
        status: str = "running",
        job_id: str | None = None,
        summary: str = "",
        approval_payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        task_id = uuid.uuid4().hex[:10]
        now = _utc_now()
        payload_json = json.dumps(approval_payload, default=str) if approval_payload else ""
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO agent_tasks (id, thread_id, task_type, title, status, job_id, summary, approval_payload_json, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (task_id, thread_id, task_type, title[:180], status, job_id, summary[:600], payload_json, now, now),
            )
            conn.commit()
        return {
            "id": task_id,
            "thread_id": thread_id,
            "task_type": task_type,
            "title": title[:180],
            "status": status,
            "job_id": job_id,
            "summary": summary[:600],
            "approval_payload": approval_payload,
            "created_at": now,
            "updated_at": now,
        }

    def update_task(self, task_id: str, *, status: str | None = None, summary: str | None = None) -> None:
        now = _utc_now()
        with self._lock, self._connect() as conn:
            if status is not None and summary is not None:
                conn.execute(
                    "UPDATE agent_tasks SET status = ?, summary = ?, updated_at = ? WHERE id = ?",
                    (status, summary[:600], now, task_id),
                )
            elif status is not None:
                conn.execute(
                    "UPDATE agent_tasks SET status = ?, updated_at = ? WHERE id = ?",
                    (status, now, task_id),
                )
            elif summary is not None:
                conn.execute(
                    "UPDATE agent_tasks SET summary = ?, updated_at = ? WHERE id = ?",
                    (summary[:600], now, task_id),
                )
            conn.commit()

    def list_tasks(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT id, thread_id, task_type, title, status, job_id, summary, approval_payload_json, created_at, updated_at "
                "FROM agent_tasks ORDER BY updated_at DESC LIMIT ?",
                (max(1, min(int(limit), 200)),),
            ).fetchall()
        tasks: list[dict[str, Any]] = []
        for r in rows:
            item = dict(r)
            raw_ap = item.pop("approval_payload_json", "") or ""
            if raw_ap:
                try:
                    item["approval_payload"] = json.loads(raw_ap)
                except json.JSONDecodeError:
                    item["approval_payload"] = None
            else:
                item["approval_payload"] = None
            job_id = item.get("job_id")
            if job_id and self._job_status is not None:
                try:
                    jstatus = self._job_status(job_id)
                except Exception:
                    jstatus = None
                if isinstance(jstatus, dict):
                    item["status"] = jstatus.get("state") or item["status"]
                    item["elapsed_seconds"] = jstatus.get("elapsed_seconds")
                    item["stage"] = jstatus.get("stage") or ""
                    assessment = jstatus.get("assessment") or {}
                    if isinstance(assessment, dict) and assessment.get("verdict"):
                        item["summary"] = (
                            f"{assessment.get('verdict')} ({assessment.get('recommended_disposition') or ''})".strip()
                        )
            tasks.append(item)
        return tasks

    def _execute_tool(
        self, thread_id: str, tool: str, args: dict[str, Any], model: str, worker_model: str = ""
    ) -> dict[str, Any]:
        started = time.monotonic()
        t_name = str(tool or "").strip()
        delegated_model = (worker_model or model or "").strip()
        if t_name == "list_notables":
            if self._list_notables is None:
                return {"error": "list_notables tool is not configured."}
            status = str(args.get("status") or "open")
            rows = self._list_notables(status=status)
            slim = [
                {
                    "event_id": r.get("event_id") or r.get("eventId"),
                    "search_name": r.get("search_name") or r.get("rule_name") or r.get("title"),
                    "urgency": r.get("urgency"),
                    "status": r.get("status_label") or r.get("status"),
                    "host": r.get("src_host") or r.get("dest") or r.get("host"),
                    "user": r.get("user"),
                    "owner": r.get("owner"),
                    "time": r.get("_time"),
                }
                for r in (rows or [])[:25]
            ]
            return {"count": len(rows or []), "notables": slim}

        if t_name == "list_recent_runs":
            if self._list_jobs is None:
                return {"error": "list_recent_runs tool is not configured."}
            lim = max(1, min(int(args.get("limit") or 10), 25))
            jobs = self._list_jobs()[:lim]
            return {
                "runs": [
                    {
                        "id": j.get("id"),
                        "state": j.get("state"),
                        "label": j.get("label") or j.get("title"),
                        "verdict": (j.get("assessment") or {}).get("verdict") if isinstance(j.get("assessment"), dict) else None,
                    }
                    for j in jobs
                ]
            }

        if t_name == "get_job_summary":
            jid = str(args.get("job_id") or "").strip()
            if not jid or self._job_status is None:
                return {"error": "Missing job_id or job_status tool not configured."}
            st = self._job_status(jid)
            if not st:
                return {"error": f"Job not found: {jid}"}
            a = st.get("assessment") or {}
            return {
                "id": st.get("id"),
                "state": st.get("state"),
                "stage": st.get("stage"),
                "verdict": a.get("verdict"),
                "confidence": a.get("confidence"),
                "verdict_summary": a.get("verdict_summary"),
                "tuning_recommendation": a.get("tuning_recommendation"),
            }

        if t_name == "start_investigation":
            event_id = str(args.get("event_id") or "").strip()
            if not event_id:
                return {"error": "event_id is required to start_investigation."}
            if self._list_notables is None or self._stage_notable is None or self._start_job is None:
                return {"error": "Investigation spawning tools are not configured."}
            notable_row = None
            for r in self._list_notables(status="all"):
                if str(r.get("event_id") or r.get("eventId") or "") == event_id:
                    notable_row = r
                    break
            if notable_row is None:
                return {"error": f"Notable not found for event_id={event_id}"}
            job_id = self._stage_notable(notable_row)
            chosen_model = str(args.get("model") or delegated_model or "").strip()
            self._start_job(job_id, model=chosen_model, live=True)
            title = str(notable_row.get("search_name") or notable_row.get("rule_name") or event_id)
            task = self.record_task(
                thread_id=thread_id,
                task_type="investigation",
                title=f"Investigate: {title}",
                status="running",
                job_id=job_id,
                summary=f"Spawned background investigation for event_id={event_id}",
            )
            return {
                "task_id": task["id"],
                "job_id": job_id,
                "status": "running",
                "title": task["title"],
                "elapsed_ms": round((time.monotonic() - started) * 1000),
            }

        if t_name == "search_splunk":
            spl = str(args.get("spl") or "")
            ok, err = _is_safe_readonly_spl(spl)
            if not ok:
                return {"error": err}
            if self._search_splunk is None:
                return {"error": "search_splunk tool is not configured."}
            earliest = str(args.get("earliest") or "-24h")
            latest = str(args.get("latest") or "now")
            max_rows = max(1, min(int(args.get("max_rows") or 25), MAX_SPLUNK_ROWS))
            task = self.record_task(
                thread_id=thread_id,
                task_type="splunk_search",
                title=f"SPL: {spl[:80]}",
                status="running",
                summary=f"Window {earliest} to {latest}",
            )
            try:
                rows = self._search_splunk(spl, earliest, latest, max_rows)
                self.update_task(task["id"], status="completed", summary=f"Returned {len(rows)} row(s).")
                return {"task_id": task["id"], "row_count": len(rows), "rows": rows[:max_rows]}
            except Exception as exc:
                self.update_task(task["id"], status="failed", summary=str(exc))
                return {"task_id": task["id"], "error": str(exc)}

        if t_name == "suggest_rule_tune":
            search_name = str(args.get("search_name") or "").strip()
            rec = str(args.get("tuning_recommendation") or "").strip()
            if not search_name or not rec:
                return {"error": "search_name and tuning_recommendation are required."}
            if self._suggest_tune is None:
                return {"error": "suggest_rule_tune tool is not configured."}
            task = self.record_task(
                thread_id=thread_id,
                task_type="rule_tune",
                title=f"Tune: {search_name}",
                status="running",
                summary=rec[:200],
            )
            try:
                res = self._suggest_tune(
                    search_name=search_name,
                    current_search="",
                    current_drilldown="",
                    tuning_recommendation=rec,
                    model=delegated_model,
                )
                self.update_task(
                    task["id"],
                    status="completed",
                    summary=f"target={res.get('target', 'none')} — {str(res.get('rationale') or '')[:200]}",
                )
                return {"task_id": task["id"], **res}
            except Exception as exc:
                self.update_task(task["id"], status="failed", summary=str(exc))
                return {"task_id": task["id"], "error": str(exc)}

        if t_name == "propose_notable_update":
            event_id = str(args.get("event_id") or "").strip()
            if not event_id:
                return {"error": "event_id is required for propose_notable_update."}
            payload = {
                "event_id": event_id,
                "owner": str(args.get("owner") or "").strip(),
                "status": str(args.get("status") or "").strip(),
                "disposition": str(args.get("disposition") or "").strip(),
                "comment": str(args.get("comment") or "").strip(),
            }
            bits = [f"{k}={v}" for k, v in payload.items() if k != "event_id" and v]
            summary = f"Pending approval: {', '.join(bits) or 'no fields specified'}"
            task = self.record_task(
                thread_id=thread_id,
                task_type="approval_notable_update",
                title=f"Approve notable update: {event_id}",
                status="pending_approval",
                summary=summary,
                approval_payload=payload,
            )
            return {
                "task_id": task["id"],
                "status": "pending_approval",
                "summary": summary,
            }

        if t_name == "propose_rule_update":
            search_name = str(args.get("search_name") or "").strip()
            if not search_name:
                return {"error": "search_name is required for propose_rule_update."}
            proposed_search = args.get("proposed_search")
            proposed_drilldown = args.get("proposed_drilldown")
            rationale = str(args.get("rationale") or "").strip()
            payload = {
                "search_name": search_name,
                "proposed_search": str(proposed_search) if proposed_search not in (None, "") else None,
                "proposed_drilldown": str(proposed_drilldown) if proposed_drilldown not in (None, "") else None,
                "rationale": rationale,
            }
            summary = f"Pending approval: {rationale or 'proposed SPL edit'}"
            task = self.record_task(
                thread_id=thread_id,
                task_type="approval_rule_update",
                title=f"Approve rule update: {search_name}",
                status="pending_approval",
                summary=summary,
                approval_payload=payload,
            )
            return {
                "task_id": task["id"],
                "status": "pending_approval",
                "summary": summary,
            }

        return {"error": f"Unknown tool: {t_name}"}

    def decide_task(self, task_id: str, decision: str) -> dict[str, Any]:
        """Explicit analyst gate to approve or reject a queued write-action task."""
        clean_decision = str(decision or "").strip().lower()
        if clean_decision not in {"approve", "reject"}:
            raise ValueError("Decision must be 'approve' or 'reject'.")
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT id, task_type, title, status, approval_payload_json FROM agent_tasks WHERE id = ?",
                (task_id,),
            ).fetchone()
        if row is None:
            raise ValueError(f"Task not found: {task_id}")
        if row["status"] != "pending_approval":
            raise ValueError(f"Task {task_id} is not pending approval (status={row['status']}).")
        if clean_decision == "reject":
            self.update_task(task_id, status="rejected", summary="Rejected by analyst.")
            return {"ok": True, "task_id": task_id, "status": "rejected"}
        payload = json.loads(row["approval_payload_json"] or "{}")
        task_type = row["task_type"]
        try:
            if task_type == "approval_notable_update":
                if self._update_notable is None:
                    raise RuntimeError("update_notable handler is not configured.")
                self._update_notable(**payload)
                self.update_task(task_id, status="completed", summary="Approved & applied to Splunk ES.")
            elif task_type == "approval_rule_update":
                if self._apply_rule_update is None:
                    raise RuntimeError("apply_rule_update handler is not configured.")
                self._apply_rule_update(
                    search_name=payload["search_name"],
                    proposed_search=payload.get("proposed_search"),
                    proposed_drilldown=payload.get("proposed_drilldown"),
                    approved=True,
                )
                self.update_task(task_id, status="completed", summary="Approved & applied rule update to Splunk ES.")
            else:
                raise RuntimeError(f"Unsupported approval task type: {task_type}")
            return {"ok": True, "task_id": task_id, "status": "completed"}
        except Exception as exc:
            self.update_task(task_id, status="failed", summary=str(exc))
            raise

    def send_message(
        self,
        thread_id: str,
        user_text: str,
        *,
        model: str = "",
        worker_model: str = "",
        tools_mode: str = "auto",
        provider: Any | None = None,
    ) -> dict[str, Any]:
        text = (user_text or "").strip()
        if not text:
            raise ValueError("Message cannot be empty.")
        if not thread_id:
            thread = self.create_thread(text[:60])
            thread_id = thread["id"]
        else:
            existing = [t for t in self.list_threads() if t["id"] == thread_id]
            if not existing:
                self.create_thread(text[:60])
        self._append_message(thread_id, "user", text)

        active_provider = _resolve_provider(model=model, explicit_provider=provider)
        if active_provider is None:
            reply = self._append_message(
                thread_id,
                "assistant",
                "No live LLM endpoint is configured (offline/mock mode). Configure `gemini` or `api_gateway` in `.env` to use Agent Chat.",
            )
            return {"thread_id": thread_id, "reply": reply, "tool_calls": [], "tools_enabled": False}

        mode = str(tools_mode or "auto").strip().lower()
        use_tools = mode == "on" or (mode != "off" and _needs_tools(text))

        from llm.redaction import redact_payload
        from llm.token_vault import TokenVault

        history = self.get_messages(thread_id)[-12:]
        vault = TokenVault(f"agent-chat-{thread_id}")
        tool_trace: list[dict[str, Any]] = []
        try:
            if not use_tools:
                wire_payload = redact_payload(
                    {"conversation": [{"role": m["role"], "content": m["content"]} for m in history]},
                    vault,
                )
                raw = active_provider.complete_json(CHAT_SYSTEM_PROMPT, json.dumps(wire_payload, indent=2))
                decision = _parse_json_object(raw)
                final_message = vault.restore(_extract_reply_text(decision, raw))
                if not final_message:
                    final_message = "I could not parse a valid response from the model."
            else:
                scratchpad: list[dict[str, Any]] = []
                final_message = ""
                for _step in range(MAX_TOOL_STEPS):
                    wire_payload = redact_payload(
                        {
                            "conversation": [{"role": m["role"], "content": m["content"]} for m in history],
                            "tool_results": scratchpad,
                        },
                        vault,
                    )
                    raw = active_provider.complete_json(SYSTEM_PROMPT, json.dumps(wire_payload, indent=2))
                    decision = _parse_json_object(raw)
                    dtype = str(decision.get("type") or "").strip().lower()
                    if dtype == "tool" or (decision.get("tool") and dtype != "reply"):
                        tool_name = str(decision.get("tool") or "").strip()
                        raw_args = decision.get("args") if isinstance(decision.get("args"), dict) else {}
                        restored_args = {
                            k: vault.restore(v) if isinstance(v, str) else v
                            for k, v in raw_args.items()
                        }
                        result = self._execute_tool(
                            thread_id, tool_name, restored_args, model, worker_model=worker_model
                        )
                        note = vault.restore(str(decision.get("note") or "").strip())
                        tool_trace.append({
                            "tool": tool_name,
                            "args": restored_args,
                            "note": note,
                            "ok": "error" not in result,
                            "summary": result.get("error") or (
                                f"Spawned job {result['job_id']}" if result.get("job_id")
                                else f"{result.get('count')} notable(s)" if "notables" in result
                                else f"{result.get('row_count')} row(s)" if "row_count" in result
                                else f"target={result.get('target')}" if "target" in result
                                else "Completed"
                            ),
                        })
                        scratchpad.append({"tool": tool_name, "result": result})
                        continue

                    final_message = vault.restore(_extract_reply_text(decision, raw))
                    if not final_message:
                        final_message = "Done." if tool_trace else "I could not parse a valid response from the model."
                    break
                else:
                    final_message = (
                        "Reached the maximum tool steps for this turn. Check the **Active Agents** tab for spawned tasks."
                    )
        finally:
            vault.close()

        reply = self._append_message(thread_id, "assistant", final_message, tool_calls=tool_trace)
        return {
            "thread_id": thread_id,
            "reply": reply,
            "tool_calls": tool_trace,
            "tools_enabled": use_tools,
            "model_used": model or "default",
            "worker_model_used": worker_model or model or "default",
        }

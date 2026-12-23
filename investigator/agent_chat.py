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


_DIRECT_SPAWN_RE = re.compile(
    r"^\s*(?:please\s+)?(?:spawn|start|launch|run)\s+(?:an?\s+)?(analyst|triage|tuning|cve_hunt|findings\s+analyst|cve\s+hunter)\s+agent(?:\s+(?:for|on|to)\s+(.+))?$",
    re.IGNORECASE,
)


def _parse_direct_spawn(text: str) -> dict[str, str] | None:
    """Fast-path explicit 'spawn a <role> agent for <ref>' commands with zero LLM overhead."""
    m = _DIRECT_SPAWN_RE.match(text or "")
    if not m:
        return None
    raw_role = re.sub(r"\s+", " ", m.group(1).strip().lower())
    role_map = {
        "analyst": "analyst",
        "findings analyst": "analyst",
        "triage": "triage",
        "tuning": "tuning",
        "cve_hunt": "cve_hunt",
        "cve hunter": "cve_hunt",
    }
    role = role_map.get(raw_role, "")
    if not role:
        return None
    tail = (m.group(2) or "").strip()
    cve_match = re.search(r"(CVE-\d{4}-\d{4,})", tail, flags=re.IGNORECASE)
    ref_id = cve_match.group(1).upper() if cve_match else (tail if role in {"triage", "tuning", "cve_hunt"} else "")
    return {"role": role, "ref_id": ref_id, "instruction": tail or f"Run {role} agent"}


def _needs_tools(text: str) -> bool:
    return bool(_TOOL_INTENT_RE.search(text or ""))


CHAT_SYSTEM_PROMPT = (
    "You are the SOC Assistant in Splunk Evidence Investigator. "
    "Preserve redaction placeholders (e.g. [HOST_1], [USER_1]) verbatim. "
    'Respond ONLY with JSON: {"type":"reply","message":"concise answer"}.'
)

TOOL_SPECS: list[dict[str, Any]] = [
    {"id": "list_notables", "label": "List Notables", "category": "read", "default_enabled": True, "schema": '{"tool":"list_notables","args":{"status":"open"|"closed"|"all"}}', "description": "List ES notables."},
    {"id": "list_recent_runs", "label": "List Recent Runs", "category": "read", "default_enabled": True, "schema": '{"tool":"list_recent_runs","args":{"limit":10}}', "description": "List local investigation runs."},
    {"id": "get_job_summary", "label": "Get Job Summary", "category": "read", "default_enabled": True, "schema": '{"tool":"get_job_summary","args":{"job_id":"<id>"}}', "description": "Read verdict & status of a run."},
    {"id": "list_agents", "label": "List SOC Agents", "category": "read", "default_enabled": True, "schema": '{"tool":"list_agents","args":{}}', "description": "List built-in SOC agents & counts."},
    {"id": "search_splunk", "label": "Search Splunk (RO)", "category": "read", "default_enabled": True, "schema": '{"tool":"search_splunk","args":{"spl":"<RO SPL>","earliest":"-24h","latest":"now","max_rows":25}}', "description": "Bounded read-only SPL search."},
    {"id": "start_investigation", "label": "Start Investigation", "category": "spawn", "default_enabled": True, "schema": '{"tool":"start_investigation","args":{"event_id":"<id>"}}', "description": "Spawn background notable triage."},
    {"id": "suggest_rule_tune", "label": "Draft Rule Tune", "category": "read", "default_enabled": True, "schema": '{"tool":"suggest_rule_tune","args":{"search_name":"<rule>","tuning_recommendation":"<text>"}}', "description": "Draft scoped SPL tuning edit."},
    {"id": "spawn_agent", "label": "Spawn Specialist Agent", "category": "spawn", "default_enabled": True, "schema": '{"tool":"spawn_agent","args":{"role":"analyst"|"triage"|"tuning"|"cve_hunt","instruction":"<goal>","ref_id":"<optional>"}}', "description": "Delegate sub-task to worker model."},
    {"id": "propose_notable_update", "label": "Propose Notable Update", "category": "write_gated", "default_enabled": False, "schema": '{"tool":"propose_notable_update","args":{"event_id":"<id>","owner":"","status":"","disposition":"","comment":""}}', "description": "Queue assign/close for approval."},
    {"id": "propose_rule_update", "label": "Propose Rule Update", "category": "write_gated", "default_enabled": False, "schema": '{"tool":"propose_rule_update","args":{"search_name":"<rule>","proposed_search":"","proposed_drilldown":"","rationale":""}}', "description": "Queue SPL edit for approval."},
]
ALL_TOOL_IDS = {t["id"] for t in TOOL_SPECS}
DEFAULT_ENABLED_TOOLS = [t["id"] for t in TOOL_SPECS if t["default_enabled"]]


def _build_tool_system_prompt(enabled_tool_ids: list[str]) -> str:
    """Build a minimal, debloated system prompt containing only currently enabled tools."""
    enabled_set = set(enabled_tool_ids)
    active = [t for t in TOOL_SPECS if t["id"] in enabled_set]
    if not active:
        return CHAT_SYSTEM_PROMPT
    tool_lines = "\n".join(f"- {t['schema']} — {t['description']}" for t in active)
    role_hint = ""
    if "list_agents" in enabled_set or "spawn_agent" in enabled_set:
        role_hint = (
            "SOC roles: manager, analyst (local reports), triage (event_id), tuning (rule), cve_hunt (CVE), hygiene. "
            "Ignore external platform agents.\n"
        )
    return (
        "SOC Manager in Splunk Evidence Investigator. Preserve [HOST_1]/[USER_1] placeholders.\n"
        + role_hint
        + "Tools (the host app executes these when you emit a tool JSON; NEVER claim they are unavailable):\n"
        + tool_lines
        + '\nWhen the user asks to use a tool or spawn an agent (e.g. "spawn a cve_hunt agent for CVE-X"), '
        'respond ONLY with: {"type":"tool","tool":"<name>","args":{...},"note":"short"}'
        '\nOtherwise reply JSON ONLY: {"type":"reply","message":"concise answer"}.'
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


_GREETING_ONLY_RE = re.compile(
    r"^\s*(hi|hello|hey|yo|sup|good\s+(morning|afternoon|evening)|how\s+are\s+you|hi\s+how\s+are\s+you|what\s+can\s+you\s+do|help)\b[?!.\s]*$",
    re.IGNORECASE,
)


def _derive_thread_title(text: str, max_len: int = 48) -> str:
    """Build a concise readable thread title from user text without an extra LLM call."""
    clean = re.sub(r"\s+", " ", (text or "").strip())
    if not clean or _GREETING_ONLY_RE.match(clean):
        return ""
    clean = re.sub(
        r"^(?:please\s+|can\s+you\s+|could\s+you\s+|would\s+you\s+|help\s+me\s+|i\s+want\s+(?:you\s+)?to\s+|let'?s\s+)",
        "",
        clean,
        flags=re.IGNORECASE,
    ).strip()
    clean = clean.strip(" ?!.,;:")
    if not clean:
        return ""
    if len(clean) > max_len:
        cut = clean[:max_len].rsplit(" ", 1)[0].strip()
        clean = (cut or clean[:max_len]).rstrip(" ,;:-") + "…"
    return clean[0].upper() + clean[1:]


def _resolve_provider(
    model: str = "", explicit_provider: Any | None = None, *, thinking_effort: str = "low"
) -> Any | None:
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
        if thinking_effort and hasattr(cfg, "thinking_effort"):
            cfg = replace(cfg, thinking_effort=thinking_effort)
        return GeminiProvider(cfg)
    return None


SYSTEM_PROMPT = (
    "You are the SOC Orchestrator (Manager) Agent inside Splunk Evidence Investigator.\n"
    "IMPORTANT: When asked what agents exist, list ONLY this app's built-in SOC agents below "
    "(do NOT mention Gemini Enterprise's Document Generation or File and Coding agents):\n"
    "- Manager (you): breaks down requests, coordinates sub-tasks, summarizes results.\n"
    "- analyst (Findings Analyst): reviews completed local investigation reports to cluster repeat FPs and top tuning priorities.\n"
    "- triage (Triage Investigator): runs autonomous Splunk triage on a specific notable (event_id).\n"
    "- tuning (Rule-Tuning Engineer): drafts scoped SPL tuning edits for correlation/drilldown searches.\n"
    "- cve_hunt (CVE Hunter): checks exposure for a specific CVE ID.\n"
    "- hygiene (Queue Hygiene): proposes notable assign/close updates behind explicit analyst approval.\n\n"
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
    '8. {"tool":"propose_rule_update","args":{"search_name":"<exact rule name>","proposed_search":"<optional full SPL>","proposed_drilldown":"<optional full SPL>","rationale":"<why>"}}\n'
    '9. {"tool":"spawn_agent","args":{"role":"analyst"|"triage"|"tuning"|"cve_hunt","instruction":"<goal for this specialist>","ref_id":"<optional event_id, rule name, or CVE ID>"}}\n'
    '10. {"tool":"list_agents","args":{}}\n\n'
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
        investigate_cve_fn: Callable[..., dict[str, Any]] | None = None,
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
        self._investigate_cve = investigate_cve_fn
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
                    archived INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS agent_messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    thread_id TEXT NOT NULL,
                    role TEXT NOT NULL,
                    content TEXT NOT NULL,
                    tool_calls_json TEXT NOT NULL DEFAULT '[]',
                    usage_json TEXT NOT NULL DEFAULT '',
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
                    role TEXT NOT NULL DEFAULT 'general',
                    parent_task_id TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                """
            )
            # Upgrade older DB files cleanly if columns are missing.
            cols = {row[1] for row in conn.execute("PRAGMA table_info(agent_tasks)").fetchall()}
            if "approval_payload_json" not in cols:
                conn.execute("ALTER TABLE agent_tasks ADD COLUMN approval_payload_json TEXT NOT NULL DEFAULT ''")
            if "role" not in cols:
                conn.execute("ALTER TABLE agent_tasks ADD COLUMN role TEXT NOT NULL DEFAULT 'general'")
            if "parent_task_id" not in cols:
                conn.execute("ALTER TABLE agent_tasks ADD COLUMN parent_task_id TEXT")
            tcols = {row[1] for row in conn.execute("PRAGMA table_info(agent_threads)").fetchall()}
            if "archived" not in tcols:
                conn.execute("ALTER TABLE agent_threads ADD COLUMN archived INTEGER NOT NULL DEFAULT 0")
            mcols = {row[1] for row in conn.execute("PRAGMA table_info(agent_messages)").fetchall()}
            if "usage_json" not in mcols:
                conn.execute("ALTER TABLE agent_messages ADD COLUMN usage_json TEXT NOT NULL DEFAULT ''")
            conn.commit()

    def create_thread(self, title: str = "New SOC Chat") -> dict[str, Any]:
        tid = uuid.uuid4().hex[:12]
        now = _utc_now()
        clean_title = (title or "New SOC Chat").strip()[:120]
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO agent_threads (id, title, archived, created_at, updated_at) VALUES (?, ?, 0, ?, ?)",
                (tid, clean_title, now, now),
            )
            conn.commit()
        return {"id": tid, "title": clean_title, "archived": False, "created_at": now, "updated_at": now}

    def list_threads(self, *, include_archived: bool = False) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            if include_archived:
                rows = conn.execute(
                    "SELECT id, title, archived, created_at, updated_at FROM agent_threads ORDER BY updated_at DESC LIMIT 50"
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT id, title, archived, created_at, updated_at FROM agent_threads WHERE archived = 0 ORDER BY updated_at DESC LIMIT 50"
                ).fetchall()
        out = []
        for r in rows:
            item = dict(r)
            item["archived"] = bool(item.get("archived"))
            out.append(item)
        return out

    def rename_thread(self, thread_id: str, title: str) -> dict[str, Any]:
        clean_title = (title or "").strip()[:120]
        if not clean_title:
            raise ValueError("Thread title cannot be empty.")
        now = _utc_now()
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "UPDATE agent_threads SET title = ?, updated_at = ? WHERE id = ?",
                (clean_title, now, thread_id),
            )
            conn.commit()
            if cur.rowcount == 0:
                raise ValueError(f"Thread not found: {thread_id}")
        return {"ok": True, "id": thread_id, "title": clean_title}

    def archive_thread(self, thread_id: str, archived: bool = True) -> dict[str, Any]:
        now = _utc_now()
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "UPDATE agent_threads SET archived = ?, updated_at = ? WHERE id = ?",
                (1 if archived else 0, now, thread_id),
            )
            conn.commit()
            if cur.rowcount == 0:
                raise ValueError(f"Thread not found: {thread_id}")
        return {"ok": True, "id": thread_id, "archived": bool(archived)}

    def delete_thread(self, thread_id: str) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM agent_messages WHERE thread_id = ?", (thread_id,))
            cur = conn.execute("DELETE FROM agent_threads WHERE id = ?", (thread_id,))
            conn.commit()
            if cur.rowcount == 0:
                raise ValueError(f"Thread not found: {thread_id}")
        return {"ok": True, "id": thread_id, "deleted": True}

    def get_messages(self, thread_id: str) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT id, thread_id, role, content, tool_calls_json, usage_json, created_at "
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
            raw_u = item.pop("usage_json", "") or ""
            try:
                item["usage"] = json.loads(raw_u) if raw_u else None
            except json.JSONDecodeError:
                item["usage"] = None
            out.append(item)
        return out

    def get_thread_usage(self, thread_id: str) -> dict[str, Any]:
        msgs = self.get_messages(thread_id)
        totals = {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0, "calls": 0, "context_window": None}
        for m in msgs:
            u = m.get("usage")
            if not isinstance(u, dict):
                continue
            totals["prompt_tokens"] += int(u.get("turn_in") or 0)
            totals["completion_tokens"] += int(u.get("turn_out") or 0)
            totals["total_tokens"] += int(u.get("turn_total") or 0)
            totals["calls"] += int(u.get("calls") or 0)
            if u.get("context_window"):
                totals["context_window"] = u["context_window"]
        return totals

    def _append_message(
        self,
        thread_id: str,
        role: str,
        content: str,
        tool_calls: list[dict[str, Any]] | None = None,
        usage: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        now = _utc_now()
        tc_json = json.dumps(tool_calls or [], default=str)
        u_json = json.dumps(usage, default=str) if usage else ""
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "INSERT INTO agent_messages (thread_id, role, content, tool_calls_json, usage_json, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (thread_id, role, content, tc_json, u_json, now),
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
            "usage": usage,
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
        role: str = "general",
        parent_task_id: str | None = None,
    ) -> dict[str, Any]:
        task_id = uuid.uuid4().hex[:10]
        now = _utc_now()
        payload_json = json.dumps(approval_payload, default=str) if approval_payload else ""
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO agent_tasks (id, thread_id, task_type, title, status, job_id, summary, approval_payload_json, role, parent_task_id, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (task_id, thread_id, task_type, title[:180], status, job_id, summary[:1200], payload_json, role, parent_task_id, now, now),
            )
            conn.commit()
        return {
            "id": task_id,
            "thread_id": thread_id,
            "task_type": task_type,
            "title": title[:180],
            "status": status,
            "job_id": job_id,
            "summary": summary[:1200],
            "approval_payload": approval_payload,
            "role": role,
            "parent_task_id": parent_task_id,
            "created_at": now,
            "updated_at": now,
        }

    def update_task(
        self, task_id: str, *, status: str | None = None, summary: str | None = None, job_id: str | None = None
    ) -> None:
        now = _utc_now()
        sets: list[str] = ["updated_at = ?"]
        params: list[Any] = [now]
        if status is not None:
            sets.append("status = ?")
            params.append(status)
        if summary is not None:
            sets.append("summary = ?")
            params.append(summary[:1200])
        if job_id is not None:
            sets.append("job_id = ?")
            params.append(job_id)
        params.append(task_id)
        with self._lock, self._connect() as conn:
            conn.execute(f"UPDATE agent_tasks SET {', '.join(sets)} WHERE id = ?", tuple(params))
            conn.commit()

    def list_tasks(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT id, thread_id, task_type, title, status, job_id, summary, approval_payload_json, role, parent_task_id, created_at, updated_at "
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

    def _run_findings_analyst(
        self,
        task_id: str,
        instruction: str,
        ref_id: str,
        worker_model: str,
        explicit_provider: Any | None = None,
    ) -> None:
        try:
            jobs = self._list_jobs() if self._list_jobs else []
            completed = [j for j in jobs if str(j.get("state") or "").lower() == "completed"]
            if ref_id:
                needle = ref_id.lower()
                filtered = [
                    j for j in completed
                    if needle in str(j.get("id") or "").lower()
                    or needle in str(j.get("label") or j.get("title") or "").lower()
                ]
                if filtered:
                    completed = filtered
            reports: list[dict[str, Any]] = []
            for j in completed[:15]:
                jid = str(j.get("id") or "")
                detail = self._job_status(jid) if (jid and self._job_status) else j
                a = (detail or {}).get("assessment") or {}
                reports.append({
                    "job_id": jid,
                    "label": j.get("label") or j.get("title") or "",
                    "verdict": a.get("verdict"),
                    "confidence": a.get("confidence"),
                    "disposition": a.get("recommended_disposition"),
                    "verdict_summary": str(a.get("verdict_summary") or "")[:400],
                    "tuning_recommendation": str(a.get("tuning_recommendation") or "")[:400],
                })
            if not reports:
                self.update_task(task_id, status="completed", summary="No completed investigation reports found to analyze.")
                return
            provider = _resolve_provider(model=worker_model, explicit_provider=explicit_provider)
            if provider is None:
                verdicts: dict[str, int] = {}
                for r in reports:
                    v = str(r.get("verdict") or "Unknown")
                    verdicts[v] = verdicts.get(v, 0) + 1
                summary = f"Analyzed {len(reports)} completed run(s) (offline): " + ", ".join(f"{k}={v}" for k, v in verdicts.items())
                self.update_task(task_id, status="completed", summary=summary)
                return
            from llm.redaction import redact_payload
            from llm.token_vault import TokenVault

            vault = TokenVault(f"analyst-{task_id}")
            try:
                wire = redact_payload({"instruction": instruction, "completed_reports": reports}, vault)
                raw = provider.complete_json(
                    "You are the Findings Analyst SOC sub-agent. Review the redacted completed investigation reports "
                    "and summarize recurring false positives, correlated entities/hosts, evidence gaps, and the top "
                    '1-3 rule-tuning priorities. Respond ONLY with JSON: {"summary":"concise actionable findings"}.',
                    json.dumps(wire, indent=2),
                )
                parsed = _parse_json_object(raw)
                summary = vault.restore(_extract_reply_text(parsed, raw)) or f"Analyzed {len(reports)} completed run(s)."
            finally:
                vault.close()
            self.update_task(task_id, status="completed", summary=summary)
        except Exception as exc:
            self.update_task(task_id, status="failed", summary=f"Analyst failed: {exc}")

    def _spawn_specialist(
        self,
        *,
        thread_id: str,
        parent_task_id: str | None,
        role: str,
        instruction: str,
        ref_id: str,
        worker_model: str,
        explicit_provider: Any | None = None,
        run_async: bool = True,
    ) -> dict[str, Any]:
        clean_role = str(role or "").strip().lower()
        if clean_role not in {"analyst", "triage", "tuning", "cve_hunt"}:
            return {"error": f"Unknown agent role: {clean_role}. Use analyst, triage, tuning, or cve_hunt."}
        title_suffix = f" ({ref_id})" if ref_id else (f": {instruction[:70]}" if instruction else "")
        role_titles = {
            "analyst": f"Findings Analyst{title_suffix}",
            "triage": f"Triage Investigator{title_suffix}",
            "tuning": f"Rule-Tuning Engineer{title_suffix}",
            "cve_hunt": f"CVE Hunter{title_suffix}",
        }
        task = self.record_task(
            thread_id=thread_id,
            task_type=f"agent_{clean_role}",
            title=role_titles[clean_role],
            status="running",
            summary=instruction or f"Assigned to {clean_role} agent",
            role=clean_role,
            parent_task_id=parent_task_id,
        )

        if clean_role == "triage":
            if not ref_id or not (self._list_notables and self._stage_notable and self._start_job):
                self.update_task(task["id"], status="failed", summary="triage agent requires event_id ref_id and notable tools.")
                return {"task_id": task["id"], "error": "triage agent requires event_id ref_id."}
            notable_row = next(
                (r for r in self._list_notables(status="all") if str(r.get("event_id") or r.get("eventId") or "") == ref_id),
                None,
            )
            if notable_row is None:
                self.update_task(task["id"], status="failed", summary=f"Notable not found: {ref_id}")
                return {"task_id": task["id"], "error": f"Notable not found: {ref_id}"}
            job_id = self._stage_notable(notable_row)
            self._start_job(job_id, model=worker_model, live=True)
            self.update_task(task["id"], status="running", job_id=job_id, summary=f"Running triage job {job_id} ({worker_model or 'default'})")
            return {"task_id": task["id"], "role": clean_role, "job_id": job_id, "status": "running", "parent_task_id": parent_task_id}

        def _bg() -> None:
            if clean_role == "analyst":
                self._run_findings_analyst(task["id"], instruction, ref_id, worker_model, explicit_provider=explicit_provider)
            elif clean_role == "tuning":
                if not ref_id or self._suggest_tune is None:
                    self.update_task(task["id"], status="failed", summary="tuning agent requires rule name ref_id.")
                    return
                try:
                    res = self._suggest_tune(
                        search_name=ref_id,
                        current_search="",
                        current_drilldown="",
                        tuning_recommendation=instruction,
                        model=worker_model,
                    )
                    self.update_task(
                        task["id"],
                        status="completed",
                        summary=f"target={res.get('target', 'none')} — {str(res.get('rationale') or '')[:300]}",
                    )
                except Exception as exc:
                    self.update_task(task["id"], status="failed", summary=str(exc))
            elif clean_role == "cve_hunt":
                if not ref_id or self._investigate_cve is None:
                    self.update_task(task["id"], status="failed", summary="cve_hunt agent requires CVE ID ref_id and CVE handler.")
                    return
                try:
                    res = self._investigate_cve(ref_id, {"model": worker_model})
                    linked_job_id = str(res.get("job_id") or "") or None
                    self.update_task(
                        task["id"],
                        status="completed",
                        job_id=linked_job_id,
                        summary=str(res.get("summary") or f"CVE hunt finished for {ref_id}"),
                    )
                except Exception as exc:
                    self.update_task(task["id"], status="failed", summary=str(exc))

        if run_async:
            threading.Thread(target=_bg, daemon=True).start()
        else:
            _bg()
        return {"task_id": task["id"], "role": clean_role, "status": "running", "parent_task_id": parent_task_id}

    def _execute_tool(
        self,
        thread_id: str,
        tool: str,
        args: dict[str, Any],
        model: str,
        worker_model: str = "",
        parent_task_id: str | None = None,
        explicit_provider: Any | None = None,
        run_async: bool = True,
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
                role="triage",
                parent_task_id=parent_task_id,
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
                role="tuning",
                parent_task_id=parent_task_id,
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
                role="hygiene",
                parent_task_id=parent_task_id,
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
                role="tuning",
                parent_task_id=parent_task_id,
            )
            return {
                "task_id": task["id"],
                "status": "pending_approval",
                "summary": summary,
            }

        if t_name == "list_agents":
            tasks = self.list_tasks(limit=25)
            return {
                "roles": [
                    {"role": "manager", "description": "Orchestrates requests and summarizes specialist results."},
                    {"role": "analyst", "description": "Findings Analyst: clusters repeat FPs and tuning priorities across completed local reports."},
                    {"role": "triage", "description": "Triage Investigator: runs autonomous Splunk triage on a notable event_id."},
                    {"role": "tuning", "description": "Rule-Tuning Engineer: drafts scoped correlation/drilldown SPL edits."},
                    {"role": "cve_hunt", "description": "CVE Hunter: checks Splunk exposure for a CVE ID."},
                    {"role": "hygiene", "description": "Queue Hygiene: proposes notable assign/close updates behind approval."},
                ],
                "active_task_count": sum(1 for t in tasks if t.get("status") in {"running", "pending_approval"}),
                "total_task_count": len(tasks),
            }

        if t_name == "spawn_agent":
            return self._spawn_specialist(
                thread_id=thread_id,
                parent_task_id=parent_task_id,
                role=str(args.get("role") or ""),
                instruction=str(args.get("instruction") or ""),
                ref_id=str(args.get("ref_id") or "").strip(),
                worker_model=delegated_model,
                explicit_provider=explicit_provider,
                run_async=run_async,
            )

        return {"error": f"Unknown tool: {t_name}"}

    def delete_task(self, task_id: str) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM agent_tasks WHERE parent_task_id = ?", (task_id,))
            cur = conn.execute("DELETE FROM agent_tasks WHERE id = ?", (task_id,))
            conn.commit()
            if cur.rowcount == 0:
                raise ValueError(f"Task not found: {task_id}")
        return {"ok": True, "id": task_id, "deleted": True}

    def clear_finished_tasks(self) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM agent_tasks WHERE status IN ('completed', 'failed', 'rejected')"
            )
            conn.commit()
        return {"ok": True, "deleted_count": cur.rowcount}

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
        enabled_tools: list[str] | None = None,
        provider: Any | None = None,
        run_specialists_async: bool = True,
    ) -> dict[str, Any]:
        text = (user_text or "").strip()
        if not text:
            raise ValueError("Message cannot be empty.")
        if not thread_id:
            initial_title = _derive_thread_title(text) or "New SOC Chat"
            thread = self.create_thread(initial_title)
            thread_id = thread["id"]
        else:
            existing = [t for t in self.list_threads(include_archived=True) if t["id"] == thread_id]
            if not existing:
                self.create_thread(_derive_thread_title(text) or "New SOC Chat")
            elif existing[0]["title"] == "New SOC Chat":
                derived = _derive_thread_title(text)
                if derived:
                    self.rename_thread(thread_id, derived)
        self._append_message(thread_id, "user", text)

        turn_started = time.monotonic()
        mode = str(tools_mode or "auto").strip().lower()
        allowed_tools = (
            [t for t in enabled_tools if t in ALL_TOOL_IDS]
            if enabled_tools is not None
            else list(DEFAULT_ENABLED_TOOLS)
        )
        allowed_set = set(allowed_tools)
        direct_spawn = _parse_direct_spawn(text) if ("spawn_agent" in allowed_set and mode != "off") else None
        if direct_spawn is not None:
            mgr_task = self.record_task(
                thread_id=thread_id,
                task_type="manager_goal",
                title=f"Manager: {text[:90]}",
                status="running",
                summary=f"Direct dispatch to {direct_spawn['role']} agent (workers: {worker_model or model or 'default'})",
                role="manager",
            )
            result = self._execute_tool(
                thread_id,
                "spawn_agent",
                direct_spawn,
                model,
                worker_model=worker_model,
                parent_task_id=mgr_task["id"],
                explicit_provider=provider,
                run_async=run_specialists_async,
            )
            ok = "error" not in result
            summary = (
                f"Spawned **{direct_spawn['role']}** agent"
                + (f" for `{direct_spawn['ref_id']}`" if direct_spawn["ref_id"] else "")
                + f" (task `{result.get('task_id', '')}`). Check the **Active Agents** tab for live status."
                if ok
                else f"Could not spawn **{direct_spawn['role']}** agent: {result.get('error')}"
            )
            self.update_task(mgr_task["id"], status="completed" if ok else "failed", summary=summary)
            tc = {
                "tool": "spawn_agent",
                "args": direct_spawn,
                "note": "Direct dispatch (0 LLM tokens)",
                "ok": ok,
                "summary": result.get("error") or f"Spawned {direct_spawn['role']} agent",
            }
            elapsed_s = round(time.monotonic() - turn_started, 2)
            reply = self._append_message(thread_id, "assistant", summary, tool_calls=[tc])
            return {
                "thread_id": thread_id,
                "reply": reply,
                "tool_calls": [tc],
                "tools_enabled": True,
                "elapsed_seconds": elapsed_s,
                "model_used": "direct-dispatch",
                "worker_model_used": worker_model or model or "default",
            }

        active_provider = _resolve_provider(model=model, explicit_provider=provider, thinking_effort="low")
        if active_provider is None:
            reply = self._append_message(
                thread_id,
                "assistant",
                "No live LLM endpoint is configured (offline/mock mode). Configure `gemini` or `api_gateway` in `.env` to use Agent Chat.",
            )
            return {"thread_id": thread_id, "reply": reply, "tool_calls": [], "tools_enabled": False}

        use_tools = bool(allowed_tools) and (mode == "on" or (mode != "off" and _needs_tools(text)))
        turn_usage: dict[str, Any] = {
            "turn_in": 0,
            "turn_out": 0,
            "turn_total": 0,
            "calls": 0,
            "context_window": getattr(active_provider, "context_window", None),
        }

        def _capture_usage() -> None:
            lu = getattr(active_provider, "last_usage", None)
            if not isinstance(lu, dict):
                return
            p_tok = int(lu.get("prompt_tokens") or 0)
            c_tok = int(lu.get("completion_tokens") or 0)
            t_tok = int(lu.get("total_tokens") or (p_tok + c_tok))
            turn_usage["turn_in"] += p_tok
            turn_usage["turn_out"] += c_tok
            turn_usage["turn_total"] += t_tok
            turn_usage["calls"] += 1
            if lu.get("context_window"):
                turn_usage["context_window"] = lu["context_window"]
            elif getattr(active_provider, "context_window", None):
                turn_usage["context_window"] = active_provider.context_window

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
                _capture_usage()
                decision = _parse_json_object(raw)
                final_message = vault.restore(_extract_reply_text(decision, raw))
                if not final_message:
                    final_message = "I could not parse a valid response from the model."
            else:
                active_system_prompt = _build_tool_system_prompt(allowed_tools)
                scratchpad: list[dict[str, Any]] = []
                final_message = ""
                manager_task_id: str | None = None
                for _step in range(MAX_TOOL_STEPS):
                    wire_payload = redact_payload(
                        {
                            "conversation": [{"role": m["role"], "content": m["content"]} for m in history],
                            "tool_results": scratchpad,
                        },
                        vault,
                    )
                    raw = active_provider.complete_json(active_system_prompt, json.dumps(wire_payload, indent=2))
                    _capture_usage()
                    decision = _parse_json_object(raw)
                    dtype = str(decision.get("type") or "").strip().lower()
                    if dtype == "tool" or (decision.get("tool") and dtype != "reply"):
                        tool_name = str(decision.get("tool") or "").strip()
                        if tool_name not in allowed_set:
                            scratchpad.append({
                                "tool": tool_name,
                                "result": {"error": f"Tool '{tool_name}' is disabled in this chat."},
                            })
                            continue
                        if manager_task_id is None and tool_name in {
                            "spawn_agent", "start_investigation", "suggest_rule_tune",
                            "propose_notable_update", "propose_rule_update",
                        }:
                            mgr_task = self.record_task(
                                thread_id=thread_id,
                                task_type="manager_goal",
                                title=f"Manager: {text[:90]}",
                                status="running",
                                summary=f"Orchestrating sub-tasks via {model or 'default'} (workers: {worker_model or model or 'default'})",
                                role="manager",
                            )
                            manager_task_id = mgr_task["id"]
                        raw_args = decision.get("args") if isinstance(decision.get("args"), dict) else {}
                        restored_args = {
                            k: vault.restore(v) if isinstance(v, str) else v
                            for k, v in raw_args.items()
                        }
                        result = self._execute_tool(
                            thread_id,
                            tool_name,
                            restored_args,
                            model,
                            worker_model=worker_model,
                            parent_task_id=manager_task_id,
                            explicit_provider=provider,
                            run_async=run_specialists_async,
                        )
                        note = vault.restore(str(decision.get("note") or "").strip())
                        tool_trace.append({
                            "tool": tool_name,
                            "args": restored_args,
                            "note": note,
                            "ok": "error" not in result,
                            "summary": result.get("error") or (
                                f"Spawned {result['role']} agent" if result.get("role")
                                else f"Spawned job {result['job_id']}" if result.get("job_id")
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
                if manager_task_id is not None:
                    self.update_task(
                        manager_task_id,
                        status="completed",
                        summary=f"Dispatched {len(tool_trace)} action(s). " + final_message[:240],
                    )
        finally:
            vault.close()

        elapsed_s = round(time.monotonic() - turn_started, 2)
        usage_record = {**turn_usage, "elapsed_seconds": elapsed_s} if turn_usage["calls"] else None
        reply = self._append_message(thread_id, "assistant", final_message, tool_calls=tool_trace, usage=usage_record)
        thread_usage = self.get_thread_usage(thread_id)
        print(
            f"[agent] chat turn model={model or 'default'} worker={worker_model or model or 'default'} "
            f"tools={use_tools} enabled={len(allowed_tools)} steps={len(tool_trace)} "
            f"in={turn_usage['turn_in']} out={turn_usage['turn_out']} elapsed={elapsed_s}s",
            flush=True,
        )
        return {
            "thread_id": thread_id,
            "reply": reply,
            "tool_calls": tool_trace,
            "tools_enabled": use_tools,
            "elapsed_seconds": elapsed_s,
            "usage": {
                **turn_usage,
                "session_in": thread_usage["prompt_tokens"],
                "session_out": thread_usage["completion_tokens"],
                "session_total": thread_usage["total_tokens"],
                "session_calls": thread_usage["calls"],
                "context_window": thread_usage["context_window"],
            },
            "model_used": model or "default",
            "worker_model_used": worker_model or model or "default",
        }

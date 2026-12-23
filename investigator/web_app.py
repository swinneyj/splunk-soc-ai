#!/usr/bin/env python3
"""Local-only analyst UI for explicit-start Splunk investigations with live SSE terminal streaming."""
from __future__ import annotations

import argparse
import atexit
import contextlib
import difflib
import json
import os
import platform
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

import autonomous_investigator as investigator
import cve_hunt

MAX_METADATA_LENGTH = 1_000
MAX_CONCURRENT_JOBS = 4
MAX_RETAINED_JOBS = 50
MAX_EVENTS_PER_JOB = 2_000
NOTABLES_CACHE_TTL_SECONDS = 30.0
SSE_HEARTBEAT_SECONDS = 15.0
SUPPORTED_EXTENSIONS = {".json", ".jsonl", ".csv", ".txt", ".log"}
SUPPORTED_MODELS = [
    {"id": model_id, "label": label}
    for model_id, label in investigator.runner.PLANNER_MODELS.items()
]
VALID_MODEL_IDS = {item["id"] for item in SUPPORTED_MODELS}
DEFAULT_MODEL = "mock"


_LIVE_MODELS_CACHE: tuple[float, str, list[dict[str, str]]] | None = None


def _discover_live_gemini_models() -> list[dict[str, str]]:
    """Best-effort query of /v1/models on the configured Gemini gateway (cached 60s)."""
    global _LIVE_MODELS_CACHE
    from llm.gemini import GeminiConfig, GeminiProvider

    try:
        config = GeminiConfig.from_env()
    except Exception:
        return []
    cache_key = f"{config.models_url()}|{config.key_fingerprint()}"
    now = time.monotonic()
    if _LIVE_MODELS_CACHE and (now - _LIVE_MODELS_CACHE[0]) < 60.0 and _LIVE_MODELS_CACHE[1] == cache_key:
        return list(_LIVE_MODELS_CACHE[2])
    try:
        short_config = GeminiConfig(
            api_key=config.api_key,
            model=config.model,
            endpoint_url=config.endpoint_url,
            style=config.style,
            auth=config.auth,
            timeout_seconds=5,
        )
        payload = GeminiProvider(short_config).list_models()
    except Exception:
        return []
    items = payload.get("data") if isinstance(payload.get("data"), list) else payload.get("models")
    discovered: list[dict[str, str]] = []
    if isinstance(items, list):
        for item in items:
            if not isinstance(item, dict):
                continue
            raw_id = str(item.get("id") or item.get("name") or "").strip()
            if raw_id.startswith("models/"):
                raw_id = raw_id[len("models/"):]
            if not raw_id:
                continue
            label = str(item.get("displayName") or item.get("display_name") or raw_id).strip()
            discovered.append({"id": raw_id, "label": label})
    _LIVE_MODELS_CACHE = (now, cache_key, discovered)
    return list(discovered)


def available_models() -> list[dict[str, str]]:
    """Return only models whose provider credentials are configured, plus offline mock."""
    from llm.api_gateway import api_gateway_configured
    from llm.gemini import api_key_configured

    explicit = (os.environ.get("INVESTIGATOR_LLM_PROVIDER") or "").strip().lower()
    use_gateway = api_gateway_configured() and explicit in {"", "api_gateway"}
    use_gemini = api_key_configured() and explicit in {"", "gemini"}

    models: list[dict[str, str]] = []
    seen: set[str] = set()

    def _add(model_id: str, label: str) -> None:
        if model_id and model_id not in seen:
            seen.add(model_id)
            models.append({"id": model_id, "label": label})

    if use_gateway:
        custom_gw = (os.environ.get("LLM_GATEWAY_MODEL") or "").strip()
        if custom_gw:
            _add(custom_gw, custom_gw)
        for model_id, label in investigator.runner.GATEWAY_MODELS.values():
            _add(model_id, label)
    if use_gemini:
        custom_gem = (os.environ.get("GEMINI_MODEL") or "").strip()
        if custom_gem:
            _add(custom_gem, custom_gem)
        for item in _discover_live_gemini_models():
            _add(item["id"], item["label"])
        for model_id, label in investigator.runner.GEMINI_MODELS.items():
            if model_id != "mock":
                _add(model_id, label)
    _add("mock", investigator.runner.GEMINI_MODELS["mock"])
    return models


def _is_tool_model_entry(item: dict[str, str]) -> bool:
    combined = f"{item.get('id', '')} {item.get('label', '')}".lower()
    return any(tok in combined for tok in ("withtools", "with-tools", "with_tools", "with tools", "with tool"))


def default_model_id(models: list[dict[str, str]] | None = None) -> str:
    items = models if models is not None else available_models()
    if items:
        for preferred in ("gemini-4-neon", "neon"):
            for item in items:
                mid = item["id"].lower()
                mlabel = item.get("label", "").lower()
                if (mid == preferred or preferred in mid or preferred in mlabel) and not _is_tool_model_entry(item):
                    return item["id"]
        if items[0]["id"] != "mock":
            return items[0]["id"]
    return DEFAULT_MODEL


def is_valid_model_id(model_id: str) -> bool:
    if model_id in VALID_MODEL_IDS:
        return True
    if model_id in {item["id"] for item in available_models()}:
        return True
    return model_id in {
        (os.environ.get("GEMINI_MODEL") or "").strip(),
        (os.environ.get("LLM_GATEWAY_MODEL") or "").strip(),
    } - {""}


def _utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _local_clock() -> str:
    return datetime.now().strftime("%H:%M:%S")


def classify_terminal_line(line: str) -> str:
    stripped = line.strip()
    if stripped.startswith(("PS>", "$ ", "> ")):
        return "cmd"
    if stripped.startswith("[web]") or stripped.startswith("[runner]") or stripped.startswith("[demo]"):
        return "meta"
    if stripped.startswith("=== ") and stripped.endswith(" ==="):
        return "banner"
    if stripped.startswith(("SPL:", "Window:", "Question:")):
        return "spl"
    if stripped.startswith(("Results:", "Fields:", "Evidence delta:", "Result count:", "Using executable contract:", "Investigation database ID:", "Final report:", "Verdict:", "Confidence:", "Recommended ES action:")):
        return "highlight"
    if stripped.startswith("Result "):
        return "row"
    if any(token in stripped.lower() for token in ("error:", "traceback", "failed", "exception", "cancelled", "timed out")):
        return "error"
    return "log"


@dataclass
class Submission:
    evidence: str
    source_name: str
    earliest: str
    latest: str
    host: str = ""
    user: str = ""
    retain_unredacted_local_copy: bool = False
    stage_path: Path | None = None
    local_evidence_path: Path | None = None


@dataclass
class Job:
    job_id: str = ""
    submission: Submission | None = None
    notable: dict[str, Any] | None = None
    cve_hunt: dict[str, Any] | None = None
    demo: bool = False
    model: str = DEFAULT_MODEL
    environment: str = "cloud-es"
    live_mode: bool = True
    thinking_effort: str = "default"
    conclusion_model: str = ""
    state: str = "review"
    stage: str = "Awaiting analyst approval"
    progress_percent: int = 0
    activity: list[str] = field(default_factory=list)
    events: list[dict[str, Any]] = field(default_factory=list)
    next_seq: int = 1
    output: str = ""
    report_path: str = ""
    error: str = ""
    command_preview: str = ""
    created_at: str = field(default_factory=_utc_iso)
    started_at: float | None = None
    finished_at: float | None = None
    persisted_elapsed_seconds: float = 0.0
    process: subprocess.Popen[str] | None = field(default=None, repr=False)
    cancel_requested: bool = False
    auto_triaged: bool = False
    archived: bool = False
    token_usage: dict[str, Any] | None = None
    condition: threading.Condition = field(default_factory=threading.Condition, repr=False)


class ReuseThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


class InvestigationWebApp:
    """Keep app state in-process; each analyst submission requires an explicit start."""

    def __init__(self, workspace: Path, environment: str | None = None) -> None:
        self.workspace = workspace
        self.environment = (environment or investigator.runner.active_environment()).lower()
        if self.environment not in investigator.runner.VALID_ENVIRONMENTS:
            raise ValueError("environment must be local, lab, or cloud-es")
        self.profile = investigator.runner.set_active_environment(self.environment)
        self.staging = Path(tempfile.mkdtemp(prefix="splunk-investigator-web-"))
        self.jobs: dict[str, Job] = {}
        self.job_order: list[str] = []
        self.lock = threading.Lock()
        self._db_lock = threading.Lock()
        self._closed = False
        self._stop_event = threading.Event()
        self._auto_triage_wake = threading.Event()
        self._auto_triage_tick_lock = threading.Lock()
        self.auto_triage_enabled = False
        self.auto_triage_interval_seconds = 300
        self.auto_triage_min_urgency = "medium"
        self.auto_triage_cooldown_minutes = 30
        self.auto_triage_max_per_hour = 10
        self.auto_triage_model = "gemini-4-neon"
        self.auto_triage_last_poll_at = ""
        self.auto_triage_last_note = "Off"
        self.auto_triage_active_job_id = ""
        self._notables_cache: dict[str, tuple[float, list[dict[str, Any]]]] = {}
        self._owners_cache: tuple[float, list[dict[str, str]]] | None = None
        self._contracts_cache: tuple[float, list[dict[str, Any]]] | None = None
        self.cve_cache = cve_hunt.CveFeedCache(
            cache_path=self.workspace / "cve_feed_cache.json",
            auto_start=False,
        )
        self._bind_history_db()
        self._init_history_db()
        self._load_persisted_jobs()
        from agent_chat import AgentChatManager
        self.agent_chat = AgentChatManager(
            self._history_db.with_name(self._history_db.stem + "_agent_chat.sqlite3"),
            list_notables_fn=lambda status="open": self.list_notables(status=status),
            list_jobs_fn=self.list_jobs,
            job_status_fn=self._safe_job_status,
            stage_notable_fn=self.stage_notable,
            start_job_fn=lambda jid, model="", live=True: self.start_job(jid, model=model or None, live=live),
            suggest_tune_fn=self.suggest_rule_tune,
            search_splunk_fn=self._agent_search_splunk,
            update_notable_fn=self.update_notable,
            apply_rule_update_fn=self.apply_rule_update,
            investigate_cve_fn=self._agent_investigate_cve,
        )
        threading.Thread(target=self._auto_triage_loop, daemon=True).start()
        atexit.register(self.cleanup)

    def _agent_investigate_cve(self, cve_id: str, opts: dict[str, Any]) -> dict[str, Any]:
        payload = dict(opts or {})
        kw = str(payload.get("product_keyword") or "").strip()
        if not kw:
            meta: dict[str, Any] | None = None
            try:
                meta = self.cve_cache.find_cve(cve_id) or self.lookup_cve(cve_id)
            except Exception:
                meta = None
            if isinstance(meta, dict):
                kw = str(
                    meta.get("suggested_keyword")
                    or meta.get("product_keyword")
                    or (meta.get("products")[0] if isinstance(meta.get("products"), list) and meta.get("products") else "")
                    or meta.get("vendor")
                    or ""
                ).strip()
                if meta.get("is_os_cve"):
                    payload.setdefault("is_os_cve", True)
                if meta.get("version_range"):
                    payload.setdefault("version_range", meta["version_range"])
        if not kw:
            raise ValueError(
                f"Could not auto-detect product keyword for {cve_id}. "
                "Specify one in chat, e.g. 'Spawn a cve_hunt agent for CVE-2026-66240 openssl'."
            )
        payload["product_keyword"] = kw
        res = self.investigate_cve(cve_id, payload)
        verdict = (res or {}).get("verdict")
        if isinstance(verdict, dict):
            exposure = str(verdict.get("exposure_status") or "COMPLETED")
            sev = str(verdict.get("severity") or "")
            action = str(verdict.get("recommended_next_action") or "").strip()
            plugin_note = str(verdict.get("plugin_coverage_note") or "").strip()
            parts = [f"**{cve_id}** (`{kw}`) — **{exposure}**" + (f" ({sev})" if sev else "")]
            if action:
                parts.append(action)
            if plugin_note:
                parts.append(plugin_note)
            summary = "\n".join(parts)
        else:
            summary = f"**{cve_id}** (`{kw}`): {verdict or (res or {}).get('summary') or 'completed'}"
        linked_job_id = str((res or {}).get("job_id") or "") or None
        return {"summary": summary, "job_id": linked_job_id, "result": res}

    def _safe_job_status(self, job_id: str) -> dict[str, Any] | None:
        try:
            return self.job_status(job_id)
        except KeyError:
            return None

    def _agent_search_splunk(self, spl: str, earliest: str, latest: str, max_rows: int) -> list[dict[str, Any]]:
        if not investigator.runner.splunk_connected(self.environment):
            raise RuntimeError("No Splunk environment connected (switch Target to lab or cloud-es).")
        client = investigator.runner.create_splunk_client(self.environment, max_rows=max_rows)
        result = client.search("agent-chat-readonly", spl, earliest, latest)
        return result.rows[:max_rows]

    def _bind_history_db(self) -> None:
        db_override = os.environ.get("SPLUNK_INVESTIGATOR_SQLITE", "").strip()
        if db_override or self.workspace.resolve() == Path(__file__).resolve().parent:
            self._history_db = investigator.runner.sqlite_db_path(self.environment)
        else:
            db_name = investigator.runner.active_database_name(self.environment)
            self._history_db = self.workspace / f"{db_name}.sqlite3"

    def _init_history_db(self) -> None:
        self._history_db.parent.mkdir(parents=True, exist_ok=True)
        with contextlib.closing(sqlite3.connect(self._history_db)) as conn, conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS web_recent_runs (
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
                    events TEXT NOT NULL DEFAULT '[]',
                    elapsed_seconds REAL NOT NULL DEFAULT 0,
                    submission TEXT NOT NULL
                )
            """)
            # Existing local databases may predate the event/elapsed columns.
            columns = {row[1] for row in conn.execute("PRAGMA table_info(web_recent_runs)")}
            if "events" not in columns:
                conn.execute("ALTER TABLE web_recent_runs ADD COLUMN events TEXT NOT NULL DEFAULT '[]'")
            if "elapsed_seconds" not in columns:
                conn.execute("ALTER TABLE web_recent_runs ADD COLUMN elapsed_seconds REAL NOT NULL DEFAULT 0")
            if "auto_triaged" not in columns:
                conn.execute("ALTER TABLE web_recent_runs ADD COLUMN auto_triaged INTEGER NOT NULL DEFAULT 0")
            if "archived" not in columns:
                conn.execute("ALTER TABLE web_recent_runs ADD COLUMN archived INTEGER NOT NULL DEFAULT 0")
            conn.execute("""
                CREATE TABLE IF NOT EXISTS auto_triage_seen (
                    event_id TEXT PRIMARY KEY,
                    environment TEXT NOT NULL,
                    search_name TEXT NOT NULL DEFAULT '',
                    host TEXT NOT NULL DEFAULT '',
                    job_id TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS splunk_write_audit (
                    id TEXT PRIMARY KEY,
                    environment TEXT NOT NULL,
                    action TEXT NOT NULL,
                    target TEXT NOT NULL,
                    before_json TEXT NOT NULL,
                    after_json TEXT NOT NULL,
                    response_json TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
            """)
            conn.commit()

    def _persist_job(self, job_id: str) -> None:
        if self._closed:
            return
        with self.lock:
            job = self.jobs.get(job_id)
            if not job:
                return
            if job.cve_hunt:
                submission = {"type": "cve_hunt", **job.cve_hunt}
            elif job.notable:
                submission = {"type": "notable", "notable": job.notable}
            else:
                submission = {
                    "type": "ad_hoc_evidence",
                    "source_name": job.submission.source_name if job.submission else "",
                    "evidence": job.submission.evidence if job.submission else "",
                    "earliest": job.submission.earliest if job.submission else "",
                    "latest": job.submission.latest if job.submission else "",
                    "host": job.submission.host if job.submission else "",
                    "user": job.submission.user if job.submission else "",
                }
            elapsed = job.persisted_elapsed_seconds
            if job.started_at is not None:
                end = job.finished_at if job.finished_at is not None else time.monotonic()
                elapsed = max(0.0, end - job.started_at)
            job.persisted_elapsed_seconds = elapsed
            values = (job_id, job.environment, job.state, job.model, int(job.demo), job.created_at,
                      job.started_at, job.finished_at, job.stage, job.progress_percent,
                      job.report_path, job.error, job.command_preview, job.output,
                      json.dumps(job.activity[-250:]), json.dumps(job.events[-MAX_EVENTS_PER_JOB:]), elapsed,
                      int(job.auto_triaged), int(job.archived), json.dumps(submission))
        with self._db_lock:
            if self._closed or not self._history_db.exists():
                return
            try:
                with contextlib.closing(sqlite3.connect(self._history_db)) as conn, conn:
                    conn.execute("""
                        INSERT INTO web_recent_runs
                        (id, environment, state, model, demo, created_at, started_at, finished_at,
                         stage, progress_percent, report_path, error, command_preview, output, activity, events,
                         elapsed_seconds, auto_triaged, archived, submission)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(id) DO UPDATE SET
                            environment = excluded.environment,
                            state = excluded.state,
                            model = excluded.model,
                            demo = excluded.demo,
                            created_at = excluded.created_at,
                            started_at = excluded.started_at,
                            finished_at = excluded.finished_at,
                            stage = excluded.stage,
                            progress_percent = excluded.progress_percent,
                            report_path = excluded.report_path,
                            error = excluded.error,
                            command_preview = excluded.command_preview,
                            output = excluded.output,
                            activity = excluded.activity,
                            events = excluded.events,
                            elapsed_seconds = excluded.elapsed_seconds,
                            auto_triaged = excluded.auto_triaged,
                            archived = excluded.archived,
                            submission = excluded.submission
                    """, values)
                    conn.commit()
            except sqlite3.OperationalError:
                if self._closed or not self._history_db.exists():
                    return
                raise

    def _load_persisted_jobs(self) -> None:
        with contextlib.closing(sqlite3.connect(self._history_db)) as conn, conn:
            rows = conn.execute("""
                SELECT id, state, model, demo, created_at, started_at, finished_at, stage,
                       progress_percent, report_path, error, command_preview, output, activity, events,
                       elapsed_seconds, auto_triaged, archived, submission
                FROM web_recent_runs WHERE environment = ? ORDER BY created_at DESC, rowid DESC LIMIT ?
            """, (self.environment, MAX_RETAINED_JOBS)).fetchall()
        for row in reversed(rows):
            (job_id, state, model, demo, created_at, started_at, finished_at, stage,
             progress, report_path, error, command_preview, output, activity, events_raw,
             elapsed_seconds, auto_triaged_val, archived_val, submission_raw) = row
            try:
                submission = json.loads(submission_raw)
                activity_list = json.loads(activity or "[]")
                events_list = json.loads(events_raw or "[]")
            except (TypeError, json.JSONDecodeError):
                continue
            if not isinstance(activity_list, list):
                activity_list = []
            if not isinstance(events_list, list):
                events_list = []
            if not events_list and activity_list:
                events_list = [
                    {"seq": idx, "ts": "", "kind": classify_terminal_line(str(line)), "text": str(line)}
                    for idx, line in enumerate(activity_list, start=1)
                ]
            # No child process survives an application restart. Preserve an interrupted
            # in-flight record as cancelled rather than implying it remains active.
            was_running = state == "running"
            if was_running:
                state = "cancelled"
                stage = "Investigation interrupted by web-app restart"
                error = "The web app restarted while this investigation was running."
            with self.lock:
                if job_id in self.jobs:
                    continue
            if submission.get("type") == "cve_hunt":
                job = Job(job_id=job_id, cve_hunt=submission, model=model, environment=self.environment)
            elif submission.get("type") == "notable":
                job = Job(job_id=job_id, notable=submission.get("notable") or {}, model=model, environment=self.environment)
            else:
                sub = Submission(submission.get("evidence", ""), submission.get("source_name", "pasted-evidence.log"),
                                 submission.get("earliest", ""), submission.get("latest", ""),
                                 submission.get("host", ""), submission.get("user", ""))
                job = Job(job_id=job_id, submission=sub, model=model, environment=self.environment)
            job.demo = bool(demo)
            job.auto_triaged = bool(auto_triaged_val)
            job.archived = bool(archived_val)
            job.state = state
            job.created_at = created_at
            # Monotonic timestamps are process-local; use persisted_elapsed_seconds across restarts.
            job.started_at = None
            job.finished_at = None
            job.stage, job.progress_percent = stage, int(progress or 0)
            job.report_path, job.error, job.command_preview = report_path or "", error or "", command_preview or ""
            job.output, job.activity, job.events = output or "", activity_list, events_list
            job.next_seq = max((int(event.get("seq", 0)) for event in job.events if isinstance(event, dict)), default=0) + 1
            job.persisted_elapsed_seconds = float(elapsed_seconds or 0)
            with self.lock:
                self._register_job_locked(job_id, job)
            if was_running:
                self._persist_job(job_id)

    def delete_job(self, job_id: str) -> None:
        with self.lock:
            job = self.jobs.get(job_id)
            if not job:
                raise KeyError("Submission was not found.")
            if job.state == "running":
                raise ValueError("Stop the running investigation before deleting it.")
            self.jobs.pop(job_id, None)
            self.job_order = [item for item in self.job_order if item != job_id]
        with self._db_lock:
            if not self._closed and self._history_db.parent.exists():
                with contextlib.closing(sqlite3.connect(self._history_db)) as conn, conn:
                    conn.execute("DELETE FROM web_recent_runs WHERE id = ? AND environment = ?", (job_id, self.environment))
                    conn.commit()

    def set_job_archived(self, job_id: str, archived: bool = True) -> dict[str, Any]:
        with self.lock:
            job = self.jobs.get(job_id)
            if not job:
                raise KeyError("Submission was not found.")
            job.archived = bool(archived)
        self._persist_job(job_id)
        return self.job_status(job_id)

    def batch_jobs_action(self, job_ids: list[str], action: str) -> dict[str, Any]:
        norm_action = str(action or "").strip().lower()
        if norm_action not in {"archive", "unarchive", "delete"}:
            raise ValueError("action must be archive, unarchive, or delete.")
        if not isinstance(job_ids, list) or not job_ids:
            raise ValueError("ids must be a non-empty list of run IDs.")
        updated = 0
        skipped_running: list[str] = []
        for raw_id in job_ids:
            jid = str(raw_id or "").strip()
            if not jid:
                continue
            with self.lock:
                job = self.jobs.get(jid)
                if not job:
                    continue
                is_running = job.state == "running"
            if norm_action == "delete":
                if is_running:
                    skipped_running.append(jid)
                    continue
                self.delete_job(jid)
                updated += 1
            else:
                self.set_job_archived(jid, archived=(norm_action == "archive"))
                updated += 1
        return {"action": norm_action, "updated": updated, "skipped_running": skipped_running}

    def cleanup(self) -> None:
        self._closed = True
        self._stop_event.set()
        self._auto_triage_wake.set()
        self.cve_cache.stop()
        with self.lock:
            processes = [job.process for job in self.jobs.values() if job.process and job.process.poll() is None]
        for proc in processes:
            try:
                proc.terminate()
            except OSError:
                pass
        with self._db_lock:
            pass
        shutil.rmtree(self.staging, ignore_errors=True)

    def _register_job_locked(self, job_id: str, job: Job) -> None:
        job.job_id = job_id
        self.jobs[job_id] = job
        self.job_order.append(job_id)
        while len(self.job_order) > MAX_RETAINED_JOBS:
            oldest_id = self.job_order[0]
            oldest = self.jobs.get(oldest_id)
            if oldest and oldest.state == "running":
                break
            self.job_order.pop(0)
            self.jobs.pop(oldest_id, None)

    def _emit_event(self, job: Job, line: str, *, kind: str | None = None, update_progress: bool = False) -> dict[str, Any]:
        clean = line.rstrip("\r\n")
        event_kind = kind or classify_terminal_line(clean)
        with self.lock:
            seq = job.next_seq
            job.next_seq += 1
            entry = {
                "seq": seq,
                "ts": _local_clock(),
                "kind": event_kind,
                "text": clean,
            }
            job.events.append(entry)
            if len(job.events) > MAX_EVENTS_PER_JOB:
                job.events = job.events[-MAX_EVENTS_PER_JOB:]
            job.activity.append(clean)
            if len(job.activity) > 250:
                job.activity = job.activity[-250:]
            if update_progress:
                job.stage, job.progress_percent = progress_from_output(clean, job.progress_percent)
            parsed_usage = _parse_token_usage_line(clean)
            if parsed_usage is not None:
                job.token_usage = parsed_usage
        with job.condition:
            job.condition.notify_all()
        if job.job_id:
            self._persist_job(job.job_id)
        return entry

    def _notify_job(self, job: Job) -> None:
        with job.condition:
            job.condition.notify_all()

    def get_contracts(self, refresh: bool = False) -> list[dict[str, Any]]:
        now = time.monotonic()
        if not refresh and self._contracts_cache and (now - self._contracts_cache[0]) < 60.0:
            return self._contracts_cache[1]
        contracts = investigator.runner.registered_contracts()
        self._contracts_cache = (now, contracts)
        return contracts

    def match_contract_for_rule(self, search_name: str) -> dict[str, Any] | None:
        if not search_name:
            return None
        lowered = search_name.lower()
        for contract in self.get_contracts():
            if any(rule.lower() in lowered for rule in contract.get("match_rules", [])):
                return contract
        return None

    def health_status(self) -> dict[str, Any]:
        is_windows = os.name == "nt"
        pwsh_path = shutil.which("powershell.exe") or shutil.which("pwsh")
        profile = self.profile
        rest_client = profile.rest_client
        storage = investigator.runner.storage_backend_info(self.environment)
        requested_storage = os.environ.get("SPLUNK_INVESTIGATOR_STORAGE", "sqlite").strip().lower() or "sqlite"
        try:
            psql_path = str(investigator.runner.resolve_psql_binary())
            psql_ok = True
        except RuntimeError:
            psql_path = ""
            psql_ok = False
        storage_ok = storage["backend"] == "sqlite" or psql_ok
        from llm.api_gateway import api_gateway_configured as _gateway_configured
        gateway_configured = _gateway_configured()
        from llm.gemini import api_key_configured as _gemini_key_configured
        gemini_configured = _gemini_key_configured()
        contracts = self.get_contracts()
        splunk_on = investigator.runner.splunk_connected(self.environment)
        if profile.transport in {"none", "local", ""}:
            live_ready = storage_ok
        elif profile.transport == "lab_async_jobs":
            live_ready = storage_ok
        else:
            python_cloud_ready = investigator.runner.cloud_es_python_configured()
            live_ready = bool((python_cloud_ready or (is_windows and pwsh_path and rest_client.is_file())) and storage_ok)
        notes: list[str] = []
        if profile.transport in {"none", "local", ""}:
            notes.append("Offline mode: analyzes pasted evidence only. Switch Target to Splunk R or Splunk D for live Splunk searches.")
        elif profile.transport == "lab_async_jobs":
            if not (os.environ.get("SPLUNK_ENV_A_PASSWORD") or os.environ.get("SPLUNK_PASSWORD")):
                notes.append("SPLUNK_ENV_A_PASSWORD is not set; ad-hoc evidence still runs, but Splunk searches require credentials in .env.")
        elif not investigator.runner.cloud_es_python_configured() and (not is_windows or not pwsh_path):
            notes.append("PowerShell is unavailable on this OS; set SPLUNK_CLOUD_TOKEN (or SPLUNK_CLOUD_USERNAME + SPLUNK_CLOUD_PASSWORD) for Splunk D.")
        if requested_storage == "postgresql" and not psql_ok:
            notes.append("SPLUNK_INVESTIGATOR_STORAGE=postgresql was requested, but psql was not detected; falling back to local SQLite.")
        if not gemini_configured and not gateway_configured:
            notes.append("No live LLM API key configured — using the offline deterministic planner (mock).")
        return {
            "status": "ok",
            "environment": {
                "id": profile.environment_id,
                "display_name": profile.display_name,
                "base_url": profile.base_url,
                "transport": profile.transport,
                "splunk_connected": splunk_on,
            },
            "environments": investigator.runner.list_environment_profiles(),
            "storage": storage,
            "platform": platform.platform(),
            "python": sys.version.split()[0],
            "os_name": os.name,
            "live_execution_ready": live_ready,
            "checks": {
                "powershell": bool(pwsh_path),
                "rest_client_script": rest_client.is_file(),
                "storage": storage_ok,
                "sqlite": storage["backend"] == "sqlite",
                "psql": psql_ok,
                "gateway_api_key_configured": gateway_configured,
                "gemini_api_key_configured": gemini_configured,
            },
            "paths": {
                "workspace": str(self.workspace),
                "playbook_root": str(investigator.runner.playbook_root()),
                "rest_client": str(rest_client),
                "database": storage["target"],
                "psql": psql_path,
            },
            "registered_contracts": contracts,
            "models": (models := available_models()),
            "default_model": default_model_id(models),
            "splunk_username": (
                os.environ.get("SPLUNK_CLOUD_USERNAME")
                or os.environ.get("SPLUNK_Lab_USERNAME")
                or os.environ.get("SPLUNK_USER")
                or self.profile.default_username
                or ""
            ).strip(),
            "notes": notes,
        }

    def lookup_sop(self, rule_name: str) -> dict[str, Any]:
        sop_path, content = investigator.runner.find_advisory_sop(rule_name)
        contract = self.match_contract_for_rule(rule_name)
        return {
            "rule_name": rule_name,
            "contract": contract,
            "sop_found": sop_path is not None,
            "sop_path": str(sop_path) if sop_path else "",
            "sop_filename": sop_path.name if sop_path else "",
            "sop_excerpt": content,
        }

    def stage_submission(self, payload: dict[str, Any]) -> str:
        submission = validate_submission(payload)
        model = str(payload.get("model") or DEFAULT_MODEL)
        if not is_valid_model_id(model):
            raise ValueError(f"Unsupported Gateway model: {model}")
        raw_evidence = str(payload.get("evidence") or "")
        metadata = "\n".join(
            value for value in (f"host={submission.host}" if submission.host else "", f"user={submission.user}" if submission.user else "") if value
        )
        if metadata:
            submission.evidence = f"{metadata}\n{submission.evidence}"
            raw_evidence = f"{metadata}\n{raw_evidence}"
        job_id = str(uuid.uuid4())
        safe_name = Path(submission.source_name).name or "pasted-evidence.log"
        suffix = Path(safe_name).suffix.lower() or ".log"
        stage_path = self.staging / f"{job_id}{suffix}"
        stage_path.write_text(submission.evidence, encoding="utf-8")
        submission.stage_path = stage_path
        if submission.retain_unredacted_local_copy:
            local_evidence_path = self.staging / f"{job_id}.local-evidence{suffix}"
            local_evidence_path.write_text(raw_evidence, encoding="utf-8")
            submission.local_evidence_path = local_evidence_path
        job = Job(submission=submission, model=model, environment=self.environment, live_mode=bool(payload.get("live", True)))
        with self.lock:
            self._register_job_locked(job_id, job)
        self._persist_job(job_id)
        return job_id

    def switch_environment(self, environment: str) -> dict[str, Any]:
        """Switch Splunk target without restarting the web app. Running jobs keep their original target."""
        name = str(environment or "").strip().lower()
        if name not in investigator.runner.VALID_ENVIRONMENTS:
            raise ValueError("environment must be local, lab, or cloud-es")
        if name == self.environment:
            return self.health_status()
        for job_id in list(self.jobs):
            self._persist_job(job_id)
        self.environment = name
        self.profile = investigator.runner.set_active_environment(name)
        os.environ["SPLUNK_INVESTIGATOR_ENVIRONMENT"] = name
        self._bind_history_db()
        self._init_history_db()
        self._notables_cache.clear()
        self._owners_cache = None
        self._contracts_cache = None
        with self.lock:
            keep = {job_id: job for job_id, job in self.jobs.items() if job.state == "running"}
            self.jobs = keep
            self.job_order = [job_id for job_id in self.job_order if job_id in keep]
        self._load_persisted_jobs()
        return self.health_status()

    def list_notables(self, force_refresh: bool = False, status: str = "open") -> list[dict[str, Any]]:
        """Return recent Incident Review notables (open, closed, or all) without changing them."""
        if not investigator.runner.splunk_connected(self.environment):
            raise ValueError(
                "Incident Review notables require a Splunk environment. "
                "Switch Target to Splunk R or Splunk D."
            )
        status_key = (status or "open").strip().lower()
        if status_key not in {"open", "closed", "all"}:
            status_key = "open"
        now = time.monotonic()
        cached = self._notables_cache.get(status_key)
        if not force_refresh and cached and (now - cached[0]) < NOTABLES_CACHE_TTL_SECONDS:
            return cached[1]
        if status_key == "closed":
            where_clause = '| where _notable_status IN ("Resolved", "Closed") '
        elif status_key == "all":
            where_clause = ""
        else:
            where_clause = '| where _notable_status IN ("New", "In Progress") '
        client = investigator.runner.create_splunk_client(
            self.environment, max_rows=investigator.GLOBAL_POLICY["execution_limits"]["max_rows_per_query"]
        )
        result = client.search(
            "live-open-notables-web",
            # Cloud ES export searches otherwise return only fields used in the
            # pipeline. Explicitly projecting event_id and the stable notable
            # schema preserves selection identity; the trailing wildcard keeps
            # rule-specific evidence available to the analyst.
            '`notable` | search NOT `suppression` '
            '| eval _notable_status=coalesce(status_label, event_status, status) '
            + where_clause
            + '| table _time event_id rule_name rule_title title search_name description rule_description '
            'status status_label disposition_label comment owner urgency host orig_host src src_host dest dest_host dvc user '
            'process_name alert_destination destinationips orig_sid orig_rid sid rid drilldown_search '
            'drilldown_earliest drilldown_latest drilldown_url * '
            '| sort 0 - _time event_id | head 100',
            "-7d", "now",
        )
        enriched: list[dict[str, Any]] = []
        for original_row in result.rows:
            # Do not project a fixed field list: correlation searches carry rule-specific
            # evidence (for example Audit ID and Command Executed) needed for review.
            row = investigator.runner.normalize_notable_row(original_row)
            search_name = investigator.runner.first_value(row, "search_name", "rule_name", "rule_title", "title")
            contract = self.match_contract_for_rule(search_name)
            title = investigator.runner.notable_display_title(row)
            host = investigator.runner.notable_host(row)
            event_id = investigator.runner.first_value(row, "event_id")
            if "@@notable@@" in event_id:
                short_id = "#" + event_id.split("@@notable@@")[-1][:8]
            else:
                short_id = event_id if event_id else "no-id"
            raw_time = str(row.get("_time") or "-")
            short_time = re.sub(r"\.\d+(?:\s+[A-Z]{2,5})?$", "", raw_time).strip()
            short_title = (title[:42] + "...") if len(title) > 45 else title
            entity = host or investigator.runner.first_value(row, "user", "dest", "src") or "no entity"
            status_val = investigator.runner.first_value(row, "status_label", "status")
            status_tag = f"[{status_val}] " if (status_key != "open" and status_val) else ""
            enriched.append({
                **row,
                "_display_title": title,
                "_affected_host": host,
                "_alert_family": search_name or title or "Other",
                "_display_label": f"{status_tag}{short_time} · {short_title} · {entity} · {short_id}",
                "_contract_registered": contract is not None,
                "_playbook_id": contract["playbook_id"] if contract else "",
            })
        self._notables_cache[status_key] = (now, enriched)
        return enriched

    def list_splunk_owners(self, force_refresh: bool = False) -> dict[str, Any]:
        """Return cached assignable Splunk ES notable owners."""
        default_owner = (os.environ.get("SPLUNK_DEFAULT_OWNER") or "justin swinney").strip()
        if not investigator.runner.splunk_connected(self.environment):
            return {"owners": [], "default_owner": default_owner}
        now = time.monotonic()
        if not force_refresh and self._owners_cache and (now - self._owners_cache[0]) < 300.0:
            return {"owners": self._owners_cache[1], "default_owner": default_owner}
        client = investigator.runner.create_splunk_client(self.environment, max_rows=500)
        owners = client.list_assignable_users()
        self._owners_cache = (now, owners)
        return {"owners": owners, "default_owner": default_owner}

    def _record_write_audit(
        self,
        action: str,
        target: str,
        before: dict[str, Any],
        after: dict[str, Any],
        response: dict[str, Any],
        status: str = "applied",
    ) -> str:
        audit_id = str(uuid.uuid4())
        with self._db_lock:
            with contextlib.closing(sqlite3.connect(self._history_db)) as conn, conn:
                conn.execute(
                    """
                    INSERT INTO splunk_write_audit
                        (id, environment, action, target, before_json, after_json, response_json, status, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        audit_id,
                        self.environment,
                        action,
                        target,
                        json.dumps(before, default=str),
                        json.dumps(after, default=str),
                        json.dumps(response, default=str),
                        status,
                        _utc_iso(),
                    ),
                )
        return audit_id

    def assign_notable(
        self,
        event_id: str,
        owner: str,
        status: str = "",
        comment: str = "",
    ) -> dict[str, Any]:
        """Explicitly assign a Splunk ES notable via POST /services/notable_update."""
        if not investigator.runner.splunk_connected(self.environment):
            raise ValueError(
                "Assigning notables requires a Splunk environment. "
                "Switch Target to Lab Splunk or Enterprise Cloud ES."
            )
        clean_id = (event_id or "").strip()
        clean_owner = (owner or "").strip()
        clean_status = (status or "").strip()
        clean_comment = (comment or "").strip()
        if not clean_id:
            raise ValueError("event_id is required.")
        if not clean_owner:
            raise ValueError("owner is required.")
        client = investigator.runner.create_splunk_client(self.environment, max_rows=10)
        response = client.assign_notable(
            clean_id,
            clean_owner,
            status=clean_status or None,
            comment=clean_comment,
        )
        # Invalidate cached notables so the updated owner appears on next load.
        self._notables_cache.clear()
        audit_id = self._record_write_audit(
            action="assign_notable",
            target=clean_id,
            before={"event_id": clean_id},
            after={"owner": clean_owner, "status": clean_status, "comment": clean_comment},
            response=response,
        )
        return {
            "ok": True,
            "audit_id": audit_id,
            "event_id": clean_id,
            "owner": clean_owner,
            "status": clean_status,
            "response": response,
        }

    def update_notable(
        self,
        event_id: str,
        *,
        owner: str | None = None,
        status: str | None = None,
        urgency: str | None = None,
        disposition: str | None = None,
        comment: str | None = None,
    ) -> dict[str, Any]:
        """Explicitly update/close a Splunk ES notable via POST /services/notable_update."""
        if not investigator.runner.splunk_connected(self.environment):
            raise ValueError(
                "Updating notables requires a Splunk environment. "
                "Switch Target to Lab Splunk or Enterprise Cloud ES."
            )
        clean_id = (event_id or "").strip()
        if not clean_id:
            raise ValueError("event_id is required.")
        client = investigator.runner.create_splunk_client(self.environment, max_rows=10)
        response = client.update_notable(
            clean_id,
            owner=owner,
            status=status,
            urgency=urgency,
            disposition=disposition,
            comment=comment,
        )
        self._notables_cache.clear()
        after = {
            k: v
            for k, v in {
                "owner": (owner or "").strip(),
                "status": (status or "").strip(),
                "urgency": (urgency or "").strip(),
                "disposition": (disposition or "").strip(),
                "comment": (comment or "").strip(),
            }.items()
            if v
        }
        audit_id = self._record_write_audit(
            action="update_notable",
            target=clean_id,
            before={"event_id": clean_id},
            after=after,
            response=response,
        )
        return {
            "ok": True,
            "audit_id": audit_id,
            "event_id": clean_id,
            "updated": after,
            "response": response,
        }

    def get_rule_definition(self, search_name: str, app: str = "", owner: str = "") -> dict[str, Any]:
        """Fetch live correlation search and drilldown search definition from Splunk REST."""
        if not investigator.runner.splunk_connected(self.environment):
            raise ValueError(
                "Reading rule definitions requires a Splunk environment. "
                "Switch Target to Lab Splunk or Enterprise Cloud ES."
            )
        client = investigator.runner.create_splunk_client(self.environment, max_rows=10)
        defn = client.get_saved_search(search_name, app=app, owner=owner)
        if defn.get("match_count", 1) > 1:
            print(
                f"[web] get_rule_definition title={defn.get('title')!r} matches={defn.get('match_count')} "
                f"chosen={defn.get('owner')}/{defn.get('app')}/{defn.get('sharing') or 'unknown'} "
                f"others={defn.get('other_copies')}",
                flush=True,
            )
        return defn

    @staticmethod
    def _build_rule_diff_payload(
        current: dict[str, Any],
        proposed_search: str | None,
        proposed_drilldown: str | None,
    ) -> dict[str, Any]:
        changes: list[dict[str, Any]] = []
        updates: dict[str, str] = {}
        current_search = str(current.get("search") or "")
        current_dd = str(current.get("effective_drilldown_search") or "")
        dd_mode = str(current.get("drilldown_mode") or "singular")

        if proposed_search is not None and proposed_search != current_search:
            diff_lines = list(difflib.unified_diff(
                current_search.splitlines(keepends=False),
                proposed_search.splitlines(keepends=False),
                fromfile="current/search",
                tofile="proposed/search",
                lineterm="",
                n=3,
            ))
            changes.append({
                "field": "search",
                "label": "Correlation Search SPL",
                "before": current_search,
                "after": proposed_search,
                "diff": diff_lines,
            })
            updates["search"] = proposed_search

        if proposed_drilldown is not None and proposed_drilldown != current_dd:
            diff_lines = list(difflib.unified_diff(
                current_dd.splitlines(keepends=False),
                proposed_drilldown.splitlines(keepends=False),
                fromfile="current/drilldown_search",
                tofile="proposed/drilldown_search",
                lineterm="",
                n=3,
            ))
            if dd_mode == "plural" and isinstance(current.get("drilldown_searches"), list) and current["drilldown_searches"]:
                new_plural = [dict(item) for item in current["drilldown_searches"]]
                new_plural[0]["search"] = proposed_drilldown
                updates["action.notable.param.drilldown_searches"] = json.dumps(new_plural)
                target_field = "action.notable.param.drilldown_searches"
            else:
                updates["action.notable.param.drilldown_search"] = proposed_drilldown
                target_field = "action.notable.param.drilldown_search"
            changes.append({
                "field": target_field,
                "label": "Drilldown Search SPL",
                "before": current_dd,
                "after": proposed_drilldown,
                "diff": diff_lines,
            })

        return {
            "title": current.get("title", ""),
            "app": current.get("app", ""),
            "owner": current.get("owner", ""),
            "drilldown_mode": dd_mode,
            "has_changes": bool(changes),
            "changes": changes,
            "updates": updates,
        }

    def preview_rule_diff(
        self,
        search_name: str,
        proposed_search: str | None = None,
        proposed_drilldown: str | None = None,
        app: str = "",
        owner: str = "",
        current_override: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Compute unified diff between the current saved search and proposed edits."""
        if isinstance(current_override, dict) and current_override.get("title"):
            current = current_override
        else:
            current = self.get_rule_definition(search_name, app=app, owner=owner)
        diff_payload = self._build_rule_diff_payload(current, proposed_search, proposed_drilldown)
        return {
            "current": current,
            **diff_payload,
        }

    def suggest_rule_tune(
        self,
        search_name: str,
        current_search: str,
        current_drilldown: str,
        tuning_recommendation: str = "",
        verdict: str = "",
        verdict_summary: str = "",
        closure_note: str = "",
        model: str = "",
        provider: Any | None = None,
    ) -> dict[str, Any]:
        """Ask the redacted LLM to turn an investigation's tuning recommendation into
        concrete SPL edits for the correlation search, drilldown search, both, or none."""
        rec_text = (tuning_recommendation or "").strip()
        lower_rec = rec_text.lower()
        no_tune_markers = (
            "none required",
            "no tuning required",
            "no tuning needed",
            "no exclusion required",
            "no exclusion recommended",
            "no tuning suggested",
        )
        if (not rec_text and not verdict_summary) or (
            rec_text and any(m in lower_rec for m in no_tune_markers) and len(rec_text) < 160
        ):
            print(
                f"[web] suggest_rule_tune heuristic=none rec_len={len(rec_text)} has_summary={bool(verdict_summary)}",
                flush=True,
            )
            return {
                "target": "none",
                "rationale": rec_text or "No tuning suggested.",
                "proposed_search": "",
                "proposed_drilldown": "",
                "source": "heuristic",
            }

        # Resolve configured live provider (never send raw identifiers to the LLM).
        active_provider = provider
        if active_provider is None:
            from llm.api_gateway import ApiGatewayConfig, ApiGatewayProvider, api_gateway_configured
            from llm.gemini import GeminiConfig, GeminiProvider, api_key_configured
            explicit = (os.environ.get("INVESTIGATOR_LLM_PROVIDER") or "").strip().lower()
            try:
                if model == "mock":
                    active_provider = None
                elif api_gateway_configured() and explicit in {"", "api_gateway"}:
                    cfg = ApiGatewayConfig.from_env()
                    if model and model != "mock":
                        cfg = replace(cfg, model=model)
                    active_provider = ApiGatewayProvider(cfg)
                elif api_key_configured() and explicit in {"", "gemini"}:
                    cfg = GeminiConfig.from_env()
                    if model and model != "mock":
                        cfg = replace(cfg, model=model)
                    active_provider = GeminiProvider(cfg)
            except Exception as exc:
                return {
                    "target": "none",
                    "rationale": f"Could not initialize model for tuning suggestion: {exc}",
                    "proposed_search": "",
                    "proposed_drilldown": "",
                    "source": "error",
                }

        if active_provider is None:
            return {
                "target": "none",
                "rationale": rec_text or "No tuning suggested.",
                "proposed_search": "",
                "proposed_drilldown": "",
                "source": "offline",
            }

        from llm.redaction import redact_payload
        from llm.token_vault import TokenVault

        vault = TokenVault(f"tune-{uuid.uuid4().hex[:10]}")
        try:
            # First pass: redact structured SPL so hosts/users discovered there
            # are registered in the vault before scanning free-text prose fields.
            redacted_spl = redact_payload(
                {
                    "current_correlation_search": current_search,
                    "current_drilldown_search": current_drilldown,
                },
                vault,
            )
            redacted_meta = redact_payload(
                {
                    "search_name": search_name,
                    "verdict": verdict,
                    "verdict_summary": verdict_summary,
                    "closure_note": closure_note,
                    "tuning_recommendation": rec_text,
                },
                vault,
            )
            redacted = {**redacted_meta, **redacted_spl}
            system_prompt = (
                "You are a Splunk Enterprise Security detection engineer. "
                "Given a redacted investigation summary, tuning recommendation, and the current "
                "correlation search and drilldown search SPL, decide whether tuning is warranted "
                "for the correlation search, the drilldown search, both, or none. "
                "Rules:\n"
                "- Respond ONLY with a valid JSON object matching this exact schema:\n"
                '  {"target":"correlation"|"drilldown"|"both"|"none","rationale":"short 1-2 sentence explanation","proposed_search":"full updated correlation SPL or empty string","proposed_drilldown":"full updated drilldown SPL or empty string"}\n'
                "- Preserve ALL existing placeholders (like [HOST_1], [USER_1], $dest$, $audit_id$) exactly as given.\n"
                "- IMPORTANT: When tuning_recommendation asks to add or expand an exclusion (e.g. NOT (...)), you MUST actually splice that exclusion into the current SPL and return the COMPLETE modified SPL in proposed_search (and/or proposed_drilldown).\n"
                "- IMPORTANT: Pay close attention to secondary improvements mentioning 'drilldown' or 'drill-down' search! Even if the primary correlation search fix is already applied, if the recommendation suggests a new or scoped drill-down SPL, set target='drilldown' and put that FULL updated drilldown SPL in proposed_drilldown.\n"
                "- Only set target='none' when NEITHER the correlation search NOR the drilldown search has any recommended change.\n"
                "- Keep exclusions tightly scoped (match existing rule style). Never suggest bare shell exclusions or index=*.\n"
            )
            user_prompt = json.dumps(redacted, indent=2)
            raw_resp = active_provider.complete_json(system_prompt, user_prompt)
            parse_failed = False
            if isinstance(raw_resp, str):
                text_resp = raw_resp.strip()
                if text_resp.startswith("```"):
                    text_resp = re.sub(r"^```(?:json)?\s*|\s*```$", "", text_resp, flags=re.IGNORECASE | re.DOTALL).strip()
                try:
                    raw_resp = json.loads(text_resp)
                except json.JSONDecodeError:
                    obj_match = re.search(r"\{.*\}", text_resp, flags=re.DOTALL)
                    if obj_match:
                        try:
                            raw_resp = json.loads(obj_match.group(0))
                        except json.JSONDecodeError:
                            raw_resp = {}
                            parse_failed = True
                    else:
                        raw_resp = {}
                        parse_failed = True
            if not isinstance(raw_resp, dict):
                raw_resp = {}
                parse_failed = True
            for wrapper_key in ("result", "suggestion", "tuning", "recommendation", "data"):
                nested = raw_resp.get(wrapper_key)
                if isinstance(nested, dict) and not any(
                    k in raw_resp for k in ("target", "proposed_search", "proposed_drilldown")
                ):
                    raw_resp = nested
                    break
            raw_keys = sorted(str(k) for k in raw_resp.keys())
            target = str(raw_resp.get("target") or "none").strip().lower()
            if target not in {"correlation", "drilldown", "both", "none"}:
                target = "none"
            raw_rationale = (
                raw_resp.get("rationale")
                or raw_resp.get("tuning_summary")
                or raw_resp.get("reason")
                or raw_resp.get("explanation")
                or raw_resp.get("changes_summary")
                or raw_resp.get("changes_made")
                or raw_resp.get("root_cause")
                or raw_resp.get("summary")
                or raw_resp.get("validation_notes")
                or ""
            )
            if isinstance(raw_rationale, list):
                raw_rationale = " ".join(str(x).strip() for x in raw_rationale if str(x).strip())
            rationale = vault.restore(str(raw_rationale).strip())

            def _coerce_spl_text(val: Any) -> str:
                if isinstance(val, str):
                    return val.strip()
                if isinstance(val, list) and all(isinstance(x, str) for x in val):
                    return "\n".join(x.rstrip() for x in val if x.strip()).strip()
                if isinstance(val, dict):
                    for sub_key in ("spl", "search", "query", "value", "updated_search", "proposed_search", "content", "text"):
                        sub = val.get(sub_key)
                        if isinstance(sub, str) and sub.strip():
                            return sub.strip()
                return ""

            def _pick_spl(exact_keys: tuple[str, ...], must_include: str) -> str:
                for key in exact_keys:
                    text = _coerce_spl_text(raw_resp.get(key))
                    if text:
                        return text
                # Fuzzy fallback for unexpected model key names like
                # revised_correlation_search / final_drilldown_spl.
                for key, val in raw_resp.items():
                    kl = str(key).lower()
                    if must_include in kl and not any(
                        bad in kl for bad in ("current", "original", "old", "before", "diff", "note", "summary", "reason")
                    ):
                        text = _coerce_spl_text(val)
                        if text:
                            return text
                return ""

            raw_ps = vault.restore(_pick_spl(
                (
                    "proposed_search",
                    "proposed_correlation_search",
                    "updated_correlation_search",
                    "tuned_correlation_search",
                    "modified_correlation_search",
                    "tuned_search",
                    "updated_search",
                    "modified_search",
                    "correlation_search",
                    "new_search",
                    "search",
                ),
                "correlation",
            ))
            raw_pd = vault.restore(_pick_spl(
                (
                    "proposed_drilldown",
                    "proposed_drilldown_search",
                    "updated_drilldown_search",
                    "tuned_drilldown_search",
                    "modified_drilldown_search",
                    "tuned_drilldown",
                    "updated_drilldown",
                    "modified_drilldown",
                    "drilldown_search",
                    "new_drilldown",
                    "drilldown",
                ),
                "drilldown",
            ))
            norm_cur_s = (current_search or "").replace("\r\n", "\n").strip()
            norm_cur_d = (current_drilldown or "").replace("\r\n", "\n").strip()
            norm_ps = raw_ps.replace("\r\n", "\n").strip()
            norm_pd = raw_pd.replace("\r\n", "\n").strip()
            # If the model returned modified SPL without setting target, infer it.
            if target == "none" and (
                (norm_ps and norm_ps != norm_cur_s) or (norm_pd and norm_pd != norm_cur_d)
            ):
                target = "both" if (norm_ps and norm_pd) else ("correlation" if norm_ps else "drilldown")
            proposed_search = raw_ps if (target in {"correlation", "both"} and norm_ps and norm_ps != norm_cur_s) else ""
            proposed_dd = raw_pd if (target in {"drilldown", "both"} and norm_pd and norm_pd != norm_cur_d) else ""
            # Deterministic fallback: if the recommendation explicitly quotes a new drill-down
            # SPL inside backticks and the model missed it, extract it directly.
            if not proposed_dd and rec_text:
                dd_match = re.search(
                    r"(?:drill[\s-]?down\s+search|drill[\s-]?down)\s+(?:to|with|:)\s*`([^`]+)`",
                    rec_text,
                    flags=re.IGNORECASE,
                )
                if dd_match:
                    candidate_dd = dd_match.group(1).strip()
                    if candidate_dd and candidate_dd.replace("\r\n", "\n").strip() != norm_cur_d:
                        proposed_dd = candidate_dd
                        if not rationale or rationale.lower() == "no tuning suggested.":
                            rationale = rec_text
            if not proposed_search and not proposed_dd:
                target = "none"
                if (parse_failed or not raw_keys) and rec_text:
                    print(
                        f"[web] suggest_rule_tune parse_failed={parse_failed} raw_keys={raw_keys} rec_len={len(rec_text)}",
                        flush=True,
                    )
                    return {
                        "target": "none",
                        "rationale": (
                            "Model response did not include a usable SPL edit "
                            f"(keys={raw_keys or 'none'}). Try Suggest Tune again or edit the SPL manually."
                        ),
                        "proposed_search": "",
                        "proposed_drilldown": "",
                        "source": "error",
                    }
                if not rationale:
                    rationale = "No tuning suggested."
            elif proposed_search and proposed_dd:
                target = "both"
            elif proposed_search:
                target = "correlation"
            else:
                target = "drilldown"
            print(
                f"[web] suggest_rule_tune target={target} keys={raw_keys} "
                f"ps_len={len(proposed_search)} pd_len={len(proposed_dd)} "
                f"raw_ps={len(norm_ps)}/{norm_ps == norm_cur_s} raw_pd={len(norm_pd)}/{norm_pd == norm_cur_d}",
                flush=True,
            )
            return {
                "target": target,
                "rationale": rationale or ("Suggested tuning ready to review." if target != "none" else "No tuning suggested."),
                "proposed_search": proposed_search,
                "proposed_drilldown": proposed_dd,
                "source": "llm",
            }
        finally:
            vault.close()

    def apply_rule_update(
        self,
        search_name: str,
        proposed_search: str | None = None,
        proposed_drilldown: str | None = None,
        app: str = "",
        owner: str = "",
        approved: bool = False,
    ) -> dict[str, Any]:
        """Guardrailed write: apply approved correlation/drilldown SPL updates to Splunk."""
        if not approved:
            raise ValueError("Explicit analyst approval (approved=true) is required before modifying a Splunk rule.")
        current = self.get_rule_definition(search_name, app=app, owner=owner)
        diff_payload = self._build_rule_diff_payload(current, proposed_search, proposed_drilldown)
        if not diff_payload["has_changes"]:
            raise ValueError("No changes detected between the current Splunk rule and proposed values.")
        if proposed_search is not None and not proposed_search.strip():
            raise ValueError("Correlation search SPL cannot be empty.")
        client = investigator.runner.create_splunk_client(self.environment, max_rows=10)
        resolved_app = str(current.get("app") or app or "SplunkEnterpriseSecuritySuite")
        sharing_val = str(current.get("sharing") or "").strip().lower()
        # For app/global-shared ES correlation searches, update the shared
        # "nobody" namespace rather than creating/updating a private user copy.
        if sharing_val in {"app", "global"}:
            resolved_owner = "nobody"
        else:
            resolved_owner = str(current.get("owner") or owner or "nobody")
        response = client.update_saved_search(
            str(current.get("title") or search_name),
            resolved_owner,
            resolved_app,
            diff_payload["updates"],
        )
        audit_id = self._record_write_audit(
            action="update_saved_search",
            target=f"{resolved_owner}/{resolved_app}/{current.get('title') or search_name}",
            before={c["field"]: c["before"] for c in diff_payload["changes"]},
            after={c["field"]: c["after"] for c in diff_payload["changes"]},
            response=response,
        )
        return {
            "ok": True,
            "audit_id": audit_id,
            "title": current.get("title") or search_name,
            "app": resolved_app,
            "owner": resolved_owner,
            "changes": diff_payload["changes"],
            "response": response,
        }

    def list_recent_cves(self, tab: str = "priority", force_refresh: bool = False) -> dict[str, Any]:
        """Return cached CISA KEV / NVD emergent CVE feed rows."""
        return self.cve_cache.get_recent(tab=tab, force_refresh=force_refresh)

    def lookup_cve(self, cve_id: str) -> dict[str, Any]:
        """Look up a single CVE from cache or live NVD API 2.0."""
        return self.cve_cache.lookup_cve(cve_id)

    def investigate_cve(self, cve_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        """Run the parallel 3-query Emergent CVE Hunt against the active Splunk target."""
        if not investigator.runner.splunk_connected(self.environment):
            raise ValueError(
                "Emergent CVE Hunt requires a Splunk environment. "
                "Switch Target to Splunk R or Splunk D."
            )
        product_keyword = str(payload.get("product_keyword") or "").strip()
        version_range = str(payload.get("version_range") or "").strip()
        uri_or_pattern = str(payload.get("uri_or_pattern") or "").strip()
        lookback_days = int(payload.get("lookback_days") or 7)
        model_name = str(payload.get("model") or DEFAULT_MODEL)
        cve_meta = self.cve_cache.find_cve(cve_id)
        is_os_cve = bool(payload.get("is_os_cve")) or bool((cve_meta or {}).get("is_os_cve"))
        max_rows = int(investigator.GLOBAL_POLICY["execution_limits"]["max_rows_per_query"])

        def _client_factory() -> Any:
            return investigator.runner.create_splunk_client(self.environment, max_rows=max_rows)

        result = cve_hunt.run_cve_investigation(
            cve_id=cve_id,
            product_keyword=product_keyword,
            splunk_client_factory=_client_factory,
            version_range=version_range,
            uri_or_pattern=uri_or_pattern,
            lookback_days=lookback_days,
            is_os_cve=is_os_cve,
            cve_meta=cve_meta,
            model_name=model_name,
        )
        # Persist CVE Hunting run into web_recent_runs so it appears alongside Incident Review.
        verdict = result.get("verdict") or {}
        rpt = result.get("executive_report") or {}
        meta = result.get("report_meta") or {}
        queries = result.get("queries") or {}
        log_lines: list[tuple[str, str]] = [
            ("cmd", f'cve_hunt --cve {result.get("cve_id")} --keyword "{result.get("product_keyword")}" --lookback {lookback_days}d'),
            ("banner", f'=== SPLUNK QUERY RESULTS ({result.get("elapsed_ms", 0)} ms) ==='),
        ]
        for label, qkey in (
            ("Q1 Confirmed (tenable:sc:vuln)", "q1_confirmed"),
            ("Q1b Plugin Coverage (tenable:sc:plugin)", "q1_plugins"),
            ("Q2 Inventory Pivot (20811/22869/10107/22964)", "q2_inventory"),
            ("Q3 Active Exploitation (citrix/f5_bigip/nix, 72h)", "q3_exploitation"),
        ):
            qobj = queries.get(qkey) or {}
            if qobj:
                status_txt = "skipped (OS CVE)" if qobj.get("skipped") else f'{qobj.get("count", 0)} rows'
                log_lines.append(("highlight", f"{label}: {status_txt}"))
                if qobj.get("spl"):
                    log_lines.append(("spl", f'  SPL: {qobj["spl"]}'))
        for qk, qerr in (result.get("query_errors") or {}).items():
            log_lines.append(("error", f"Query error [{qk}]: {qerr}"))
        if verdict.get("plugin_coverage_note"):
            log_lines.append(("meta", f'Plugin Coverage: {verdict["plugin_coverage_note"]}'))
        log_lines.append(("banner", "=== VERDICT & EXECUTIVE REPORT ==="))
        log_lines.append(("meta", f'TokenVault redaction: {meta.get("redacted_token_count", 0)} tokens masked before LLM ({meta.get("provider", "deterministic")})'))
        log_lines.append(("highlight", f'Verdict: {verdict.get("exposure_status", "")}'))
        if rpt.get("executive_summary"):
            log_lines.append(("row", f'Summary: {rpt["executive_summary"]}'))
        for act in (rpt.get("prioritized_actions") or []):
            log_lines.append(("meta", f"Next action: {act}"))

        ts_now = _local_clock()
        events = [
            {"seq": idx, "ts": ts_now, "kind": kind, "text": text}
            for idx, (kind, text) in enumerate(log_lines, start=1)
        ]
        job_id = str(uuid.uuid4())
        cve_record = {
            "cve_id": result.get("cve_id", cve_id),
            "product_keyword": result.get("product_keyword", product_keyword),
            "version_range": version_range,
            "uri_or_pattern": uri_or_pattern,
            "lookback_days": lookback_days,
            "severity": verdict.get("severity", "LOW"),
            "exposure_status": verdict.get("exposure_status", ""),
            "result": result,
        }
        job = Job(
            job_id=job_id,
            cve_hunt=cve_record,
            model=str(meta.get("provider") or model_name),
            environment=self.environment,
        )
        job.state = "completed"
        job.stage = str(verdict.get("exposure_status") or f"Completed {cve_record['cve_id']}")
        job.progress_percent = 100
        job.persisted_elapsed_seconds = round(float(result.get("elapsed_ms", 0)) / 1000.0, 1)
        job.activity = [text for _, text in log_lines]
        job.events = events
        job.next_seq = len(events) + 1
        job.output = json.dumps(result, indent=2)
        with self.lock:
            self._register_job_locked(job_id, job)
        self._persist_job(job_id)
        result["job_id"] = job_id
        return result

    def stage_notable(self, notable: dict[str, Any]) -> str:
        if not investigator.runner.splunk_connected(self.environment):
            raise ValueError(
                "Incident Review notables require a Splunk environment. "
                "Switch Target to Lab Lab or Enterprise Cloud ES (cloudes)."
            )
        if not investigator.runner.first_value(notable, "event_id", "eventId", "_cd", "sid", "rule_id"):
            raise ValueError("The selected notable has no event_id.")
        # A missing contract is not an error: the investigator creates a bounded,
        # local generated playbook from Turn-0 saved-search metadata at launch.
        # Existing contracts still route normally.
        model = str(notable.get("_model") or DEFAULT_MODEL)
        if not is_valid_model_id(model):
            model = DEFAULT_MODEL
        # Preserve Splunk evidence fields such as _time and _raw. Only omit UI-only
        # metadata that this app added while rendering the selector.
        ui_metadata = {
            "_display_title", "_affected_host", "_display_label",
            "_contract_registered", "_playbook_id",
        }
        clean_notable = {key: value for key, value in notable.items() if key not in ui_metadata}
        job_id = str(uuid.uuid4())
        job = Job(notable=clean_notable, model=model, environment=self.environment, live_mode=True)
        with self.lock:
            self._register_job_locked(job_id, job)
        self._persist_job(job_id)
        return job_id

    def stage_demo(self, model: str = DEFAULT_MODEL) -> str:
        """Stage an offline simulated PowerShell live-stream run (makes zero Splunk/Gateway calls)."""
        if model not in VALID_MODEL_IDS:
            model = DEFAULT_MODEL
        job_id = str(uuid.uuid4())
        job = Job(
            notable={
                "event_id": f"demo-lotl-{job_id[:8]}",
                "search_name": "Endpoint - Suspicious LotL Process Outbound Connection - Rule",
                "rule_title": "LoTL Outbound — powershell.exe -> 198.51.100.24 on WKS-TEST-0120",
                "src_host": "WKS-TEST-0120.example.invalid",
                "user": "TEST\\analyst.test",
                "process_name": "powershell.exe",
                "alert_destination": "198.51.100.24",
                "_time": datetime.now().astimezone().isoformat(timespec="seconds"),
                "status_label": "New",
                "urgency": "high",
            },
            demo=True,
            model=model,
            environment=self.environment,
            live_mode=True,
            stage="Offline live-stream demo staged",
        )
        with self.lock:
            self._register_job_locked(job_id, job)
        self._persist_job(job_id)
        return job_id

    def start_job(
        self,
        job_id: str,
        model: str | None = None,
        live: bool | None = None,
        thinking_effort: str | None = None,
        conclusion_model: str | None = None,
    ) -> Job:
        with self.lock:
            job = self.jobs.get(job_id)
            if not job:
                raise KeyError("Submission was not found.")
            if job.state != "review":
                raise ValueError("Only a reviewed submission may be started.")
            running_count = sum(1 for item in self.jobs.values() if item.state == "running")
            if running_count >= MAX_CONCURRENT_JOBS:
                raise ValueError(f"Maximum of {MAX_CONCURRENT_JOBS} concurrent investigations reached; wait or cancel one first.")
            if model:
                if not is_valid_model_id(model):
                    raise ValueError(f"Unsupported Gateway model: {model}")
                job.model = model
            if live is not None:
                job.live_mode = bool(live)
            if thinking_effort is not None:
                norm_effort = str(thinking_effort).strip().lower()
                if norm_effort not in {"", "default", "low", "medium", "high"}:
                    raise ValueError("thinking_effort must be default, low, medium, or high.")
                job.thinking_effort = norm_effort or "default"
            if conclusion_model is not None:
                cm = str(conclusion_model).strip()
                if cm and not is_valid_model_id(cm):
                    raise ValueError(f"Unsupported conclusion model: {cm}")
                job.conclusion_model = cm
            job.state = "running"
            job.stage = "Launching investigator process"
            job.progress_percent = 5
            job.started_at = time.monotonic()
            job.persisted_elapsed_seconds = 0.0

        self._persist_job(job_id)
        if job.demo:
            job.command_preview = (
                f"PS> & python -u autonomous_investigator.py --notable-file demo.notable.json "
                f"--model {job.model} --live  # [OFFLINE SIMULATION]"
            )
            self._emit_event(job, job.command_preview, kind="cmd")
            self._emit_event(job, "[demo] Starting offline PowerShell-style SSE stream simulation (no Splunk/Gateway calls).", kind="meta")
            threading.Thread(target=self._run_demo_job, args=(job_id,), daemon=True).start()
            return job

        if job.notable:
            notable_path = self.staging / f"{job_id}.notable.json"
            notable_path.write_text(json.dumps(job.notable), encoding="utf-8")
            command = [
                sys.executable, "-u", str(self.workspace / "autonomous_investigator.py"),
                "--notable-file", str(notable_path),
                "--model", job.model, "--environment", job.environment,
            ]
        else:
            assert job.submission
            if not job.submission.stage_path or not job.submission.stage_path.is_file():
                safe_name = Path(job.submission.source_name).name or "pasted-evidence.log"
                suffix = Path(safe_name).suffix.lower() or ".log"
                stage_path = self.staging / f"{job_id}{suffix}"
                stage_path.write_text(job.submission.evidence, encoding="utf-8")
                job.submission.stage_path = stage_path
            command = [
                sys.executable, "-u", str(self.workspace / "autonomous_investigator.py"),
                "--input-file", str(job.submission.stage_path),
                f"--earliest={job.submission.earliest}",
                f"--latest={job.submission.latest}",
                "--model", job.model, "--environment", job.environment,
            ]
        if job.live_mode:
            command.append("--live")
        if job.thinking_effort and job.thinking_effort != "default":
            command.extend(["--thinking-effort", job.thinking_effort])
        if job.conclusion_model:
            command.extend(["--conclusion-model", job.conclusion_model])

        job.command_preview = "PS> & " + " ".join(
            f"'{part}'" if " " in part else part for part in command
        )
        self._emit_event(job, job.command_preview, kind="cmd")
        self._emit_event(job, "[web] Investigation started; Splunk Cloud ES remains read-only.", kind="meta")

        environment = os.environ.copy()
        environment["PYTHONUNBUFFERED"] = "1"
        environment["PYTHONIOENCODING"] = "utf-8"
        if job.model and job.model not in {"mock", "offline", "deterministic"}:
            environment["GEMINI_MODEL"] = job.model
            environment["LLM_GATEWAY_MODEL"] = job.model
        if job.thinking_effort and job.thinking_effort != "default":
            environment["GEMINI_THINKING_EFFORT"] = job.thinking_effort
        try:
            job.process = subprocess.Popen(
                command,
                cwd=self.workspace,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
                env=environment,
            )
        except OSError as exc:
            with self.lock:
                job.state = "failed"
                job.stage = "Unable to launch investigator"
                job.error = str(exc)
                job.finished_at = time.monotonic()
            self._emit_event(job, f"[web] Launch error: {exc}", kind="error")
            raise
        with self.lock:
            job.stage = "Investigator process launched; waiting for first output"
            job.progress_percent = 10
        self._emit_event(job, f"[web] PID {job.process.pid} running with --live streaming enabled. Waiting for output...", kind="meta")
        threading.Thread(target=self._collect_job, args=(job_id,), daemon=True).start()
        return job

    def cancel_job(self, job_id: str) -> Job:
        with self.lock:
            job = self.jobs.get(job_id)
            if not job:
                raise KeyError("Submission was not found.")
            if job.state != "running":
                raise ValueError("Only a running investigation can be cancelled.")
            job.cancel_requested = True
            proc = job.process
        self._emit_event(job, "[web] Cancellation requested by analyst; terminating child process...", kind="error")
        if proc and proc.poll() is None:
            try:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
            except OSError:
                pass
        return job

    def _collect_job(self, job_id: str) -> None:
        with self.lock:
            job = self.jobs[job_id]
            process = job.process
        assert process and process.stdout
        lines: list[str] = []
        self._emit_event(job, "[web] Live terminal stream connected (SSE).", kind="meta")
        heartbeat = threading.Event()
        threading.Thread(target=self._wait_heartbeat, args=(job_id, process, heartbeat), daemon=True).start()
        for raw_line in process.stdout:
            line = raw_line.rstrip("\r\n")
            if not line:
                continue
            lines.append(line)
            self._emit_event(job, line, update_progress=True)
        heartbeat.set()
        return_code = process.wait()
        output = "\n".join(lines)
        with self.lock:
            job.output = output[-40_000:]
            match = re.search(r"^(?:Final report|Investigation report written to|Playbook context report written to):\s*(.+)$", output, re.MULTILINE)
            job.report_path = match.group(1).strip() if match else ""
            job.finished_at = time.monotonic()
            cancelled = job.cancel_requested
            if cancelled:
                job.state = "cancelled"
                job.stage = "Investigation cancelled by analyst"
                job.error = "Investigation was cancelled before completion."
            elif return_code == 0:
                job.state = "completed"
                job.stage = "Investigation completed"
                job.progress_percent = 100
            else:
                job.state = "failed"
                job.stage = "Investigation failed"
                job.error = f"Investigation exited with code {return_code}."
        if cancelled:
            self._emit_event(job, "[web] Investigation stopped by analyst.", kind="error")
        elif return_code == 0:
            self._emit_event(job, "[web] Final assessment and report are ready.", kind="highlight")
        else:
            self._emit_event(job, f"[web] {job.error}", kind="error")

    def _run_demo_job(self, job_id: str) -> None:
        """Emit a realistic PowerShell-style live investigation trace for UI verification."""
        with self.lock:
            job = self.jobs[job_id]
        demo_report_path = self.staging / f"{job_id}.demo-report.json"
        demo_report = {
            "generated_at": _utc_iso(),
            "workflow": "lotl_outbound_connection",
            "mode": "offline_demo_simulation",
            "input": {
                "host": "WKS-TEST-0120",
                "destination_ip": "198.51.100.24",
                "user": "TEST\\analyst.test",
                "timestamp": _utc_iso(),
            },
            "assessment": {
                "verdict": "Benign Positive",
                "confidence": 0.94,
                "recommended_status": "Resolved",
                "recommended_disposition": "Benign Positive - Suspicious But Expected",
                "verdict_summary": "Simulated live-stream demonstration: Sysmon EventCode 1/3/22 lineage links powershell.exe to a signed internal update task contacting an attributed Enterprise service endpoint across 19 hosts over 30 days.",
                "evidence_summary": [
                    "EventCode 1: ParentImage=C:\\Windows\\System32\\svchost.exe spawned powershell.exe with signed internal telemetry check.",
                    "EventCode 3/22 + dns_resolution_map_v2.csv: 198.51.100.24 resolves to internal-repo.example.invalid.",
                    "30-day prevalence: 19 hosts contacted 198.51.100.24:443 with identical parent/script hash.",
                ],
                "evidence_gaps": ["Offline demo trace — run on Windows workstation with CAC to query live Cloud ES."],
                "closure_note": "[DEMO] Verified authorized scheduled PowerShell telemetry check on WKS-TEST-0120 to internal-repo.example.invalid (198.51.100.24:443). Benign Positive - Suspicious But Expected.",
                "tuning_recommendation": "No generic powershell.exe exclusion; consider fixed-path + signed-script hash scope only after change-control review.",
                "model": job.model,
                "completed_at": _utc_iso(),
            },
            "searches": [],
        }
        steps = [
            (0.20, "[runner] Starting autonomous investigator"),
            (0.25, "[runner] Verifying local PostgreSQL investigation schema"),
            (0.25, "[runner] PostgreSQL schema ready"),
            (0.25, "[runner] Resolving raw notable record from Cloud ES"),
            (0.30, "[runner] Running Turn-0 correlation search bootstrap"),
            (0.25, "=== SEARCH: turn-zero-full-notable ==="),
            (0.10, 'SPL: index=notable event_id="demo-lotl-0001"'),
            (0.10, "Window: -30d to now; row cap: 200"),
            (0.45, "Executing read-only search..."),
            (0.15, "Results: 1 (0.4s)"),
            (0.10, "Fields: _time, alert_destination, event_id, process_name, search_name, src_host, user"),
            (0.15, 'Result 1: {"src_host": "WKS-TEST-0120", "process_name": "powershell.exe", "alert_destination": "198.51.100.24", "user": "TEST\\\\analyst.test"}'),
            (0.30, "Using executable contract: Identity/Endpoint/Endpoint - Suspicious LoTL Process Outbound"),
            (0.25, f"Investigation database ID: {job_id}"),
            (0.20, "[runner] Workflow selected: lotl_outbound_connection"),
            (0.25, "[runner] Running initial query 1/3: Process lineage and connection/DNS evidence"),
            (0.15, "=== SEARCH: Process lineage and connection/DNS evidence ==="),
            (0.10, 'SPL: index=Windows sourcetype="XmlWinEventLog" source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" host="WKS-TEST-0120*" EventCode IN (1,3,11,22) DestinationIp="198.51.100.24" | sort 0 -_time'),
            (0.10, "Window: -24h to +5m; row cap: 200"),
            (0.55, "Executing read-only search..."),
            (0.15, "Results: 3 (0.6s)"),
            (0.10, "Fields: CommandLine, DestinationIp, DestinationPort, EventCode, Image, ParentImage, ProcessGuid, QueryName, User"),
            (0.12, 'Result 1: {"EventCode": "3", "Image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe", "DestinationIp": "198.51.100.24", "DestinationPort": "443"}'),
            (0.12, 'Result 2: {"EventCode": "1", "ParentImage": "C:\\\\Windows\\\\System32\\\\svchost.exe", "CommandLine": "powershell.exe -NoProfile -File C:\\\\ProgramData\\\\Ops\\\\HealthCheck.ps1"}'),
            (0.12, 'Result 3: {"EventCode": "22", "QueryName": "internal-repo.example.invalid", "QueryStatus": "0"}'),
            (0.15, "Evidence delta: Process lineage and connection/DNS evidence"),
            (0.10, "Result count: 3"),
            (0.25, "[runner] Running initial query 2/3: DNS attribution"),
            (0.15, "=== SEARCH: DNS attribution ==="),
            (0.10, 'SPL: | inputlookup dns_resolution_map_v2.csv | search dest_ip="198.51.100.24" | table lc_host dest_ip remoteURL'),
            (0.40, "Executing read-only search..."),
            (0.15, "Results: 1 (0.4s)"),
            (0.12, 'Result 1: {"lc_host": "wkstn-0120", "dest_ip": "198.51.100.24", "remoteURL": "internal-repo.example.invalid"}'),
            (0.15, "Evidence delta: DNS attribution"),
            (0.10, "Result count: 1"),
            (0.25, "[runner] Loaded advisory SOP: SOP_Investigation_Playbook.md"),
            (0.30, f"[runner] Requesting Gateway decision for turn 1/5 (model={job.model})..."),
            (0.55, "[runner] Gateway decision received in 0.6s: action=query"),
            (0.15, "=== AUTO TURN 1/5 ==="),
            (0.10, "Question: How many other hosts contacted 198.51.100.24 over the past 30 days?"),
            (0.15, "=== SEARCH: turn-demo-1 ==="),
            (0.10, 'SPL: index=Windows sourcetype="XmlWinEventLog" EventCode=3 DestinationIp="198.51.100.24" | stats count dc(host) as host_count values(DestinationPort) as ports'),
            (0.50, "Executing read-only search..."),
            (0.15, "Results: 1 (0.5s)"),
            (0.12, 'Result 1: {"count": "412", "host_count": "19", "ports": "443"}'),
            (0.15, "Evidence delta: Destination prevalence across enterprise"),
            (0.10, "Result count: 1"),
            (0.30, f"[runner] Requesting Gateway decision for turn 2/5 (model={job.model})..."),
            (0.45, "[runner] Gateway decision received in 0.5s: action=conclude"),
        ]
        lines: list[str] = []
        for delay, line in steps:
            if job.cancel_requested:
                with self.lock:
                    job.state = "cancelled"
                    job.stage = "Investigation cancelled by analyst"
                    job.error = "Demo stream cancelled by analyst."
                    job.finished_at = time.monotonic()
                self._emit_event(job, "[demo] Simulation cancelled.", kind="error")
                return
            time.sleep(delay)
            lines.append(line)
            self._emit_event(job, line, update_progress=True)
        demo_report_path.write_text(json.dumps(demo_report, indent=2), encoding="utf-8")
        conclusion_lines = [
            "=== AUTONOMOUS CONCLUSION ===",
            "Verdict: Benign Positive",
            "Confidence: 0.94",
            "Recommended ES action: Resolved / Benign Positive - Suspicious But Expected",
            "Summary: Simulated trace confirms authorized internal telemetry check across 19 hosts.",
            f"Final report: {demo_report_path}",
        ]
        for line in conclusion_lines:
            lines.append(line)
            self._emit_event(job, line, update_progress=True)
            time.sleep(0.08)
        with self.lock:
            job.output = "\n".join(lines)
            job.report_path = str(demo_report_path)
            job.state = "completed"
            job.stage = "Investigation completed (offline demo)"
            job.progress_percent = 100
            job.finished_at = time.monotonic()
        self._emit_event(job, "[demo] Final assessment and report are ready.", kind="highlight")

    def _wait_heartbeat(self, job_id: str, process: subprocess.Popen[str], finished: threading.Event) -> None:
        """Make slow startup prerequisites visible even before the child emits a line."""
        elapsed = 0
        while not finished.wait(15):
            if process.poll() is not None:
                return
            elapsed += 15
            with self.lock:
                job = self.jobs[job_id]
                if job.state != "running":
                    return
                if not job.events or len(job.events) <= 3:
                    job.stage = f"Waiting for PostgreSQL, Splunk CAC auth, or network ({elapsed}s)"
                    msg = f"[web] Still waiting on startup dependency or Splunk authentication ({elapsed}s elapsed)..."
                else:
                    msg = f"[web] Investigation still active ({elapsed}s elapsed; awaiting current Splunk/Gateway call)..."
            self._emit_event(job, msg, kind="meta")

    def read_report(self, job_id: str) -> dict[str, Any]:
        with self.lock:
            job = self.jobs.get(job_id)
            if not job:
                raise KeyError("Submission was not found.")
            report_path = job.report_path
        if not report_path:
            raise ValueError("No report has been produced for this investigation yet.")
        path = Path(report_path)
        if not path.is_file():
            raise ValueError(f"Report file not found: {report_path}")
        return json.loads(path.read_text(encoding="utf-8"))

    @staticmethod
    def _has_tuning_suggestion(report_path: str) -> bool:
        if not report_path:
            return False
        try:
            p = Path(report_path)
            if not p.is_file():
                return False
            data = json.loads(p.read_text(encoding="utf-8", errors="replace"))
            assessment = data.get("assessment") or data.get("conclusion") or {}
            rec = str(assessment.get("tuning_recommendation") or "").strip()
            if not rec:
                return False
            lower = rec.lower()
            no_tune_markers = (
                "none required",
                "no tuning required",
                "no tuning needed",
                "no exclusion required",
                "no exclusion recommended",
                "no tuning suggested",
            )
            if any(m in lower for m in no_tune_markers) and len(rec) < 160:
                return False
            return True
        except Exception:
            return False

    def list_jobs(self) -> list[dict[str, Any]]:
        with self.lock:
            ids = list(reversed(self.job_order))
        summaries: list[dict[str, Any]] = []
        for job_id in ids:
            status = self.job_status(job_id)
            sub_type = status["submission"]["type"]
            if sub_type == "cve_hunt":
                workflow = "CVE Hunting"
                alert_family = "CVE Hunting"
                cve_sub = status["submission"]
                label = f"{cve_sub.get('cve_id', 'CVE')} ({cve_sub.get('product_keyword', '')})"
            elif sub_type == "notable":
                workflow = "Incident Review"
                alert_family = (
                    status["submission"]["notable"].get("search_name")
                    or status["submission"]["notable"].get("rule_name")
                    or status["submission"]["notable"].get("rule_title")
                    or "Notable"
                )
                label = (
                    status["submission"]["notable"].get("rule_title")
                    or status["submission"]["notable"].get("search_name")
                    or status["submission"]["notable"].get("event_id")
                )
            elif sub_type == "threat_hunt":
                workflow = "Threat Hunting"
                alert_family = "Threat Hunting"
                label = status["submission"].get("label") or "Threat Hunt"
            else:
                workflow = "Ad hoc evidence"
                alert_family = "Ad hoc evidence"
                label = status["submission"]["source_name"]
            summaries.append({
                "id": status["id"],
                "state": status["state"],
                "stage": status["stage"],
                "progress_percent": status["progress_percent"],
                "model": status["model"],
                "demo": status["demo"],
                "auto_triaged": status["auto_triaged"],
                "archived": status["archived"],
                "created_at": status["created_at"],
                "elapsed_seconds": status["elapsed_seconds"],
                "type": sub_type,
                "workflow": workflow,
                "environment": status["environment"],
                "alert_family": alert_family,
                "label": label,
                "has_tuning_suggestion": self._has_tuning_suggestion(status.get("report_path") or ""),
            })
        return summaries

    def job_status(self, job_id: str) -> dict[str, Any]:
        with self.lock:
            job = self.jobs.get(job_id)
            if not job:
                raise KeyError("Submission was not found.")
            elapsed = job.persisted_elapsed_seconds
            if job.started_at is not None and job.state == "running":
                elapsed = max(elapsed, time.monotonic() - job.started_at)
            elif job.started_at is not None and job.finished_at is not None:
                elapsed = max(elapsed, job.finished_at - job.started_at)
            elapsed = round(max(0.0, elapsed), 1)
            assessment: dict[str, Any] | None = None
            redacted_audit: dict[str, Any] | None = None
            redacted_audit_path = ""
            report_path = job.report_path
            if report_path and job.state == "completed":
                try:
                    report_file = Path(report_path)
                    if report_file.is_file():
                        report_data = json.loads(report_file.read_text(encoding="utf-8"))
                        assessment = report_data.get("assessment")
                        audit_candidate = Path(
                            str(report_data.get("redacted_audit_path") or report_file.with_name(report_file.stem + ".gemini_redacted_audit.json"))
                        )
                        if audit_candidate.is_file():
                            redacted_audit_path = str(audit_candidate)
                            redacted_audit = json.loads(audit_candidate.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    assessment = None
                    redacted_audit = None
            return {
                "id": job_id,
                "state": job.state,
                "stage": job.stage,
                "progress_percent": job.progress_percent,
                "activity": list(job.activity),
                "events": list(job.events[-200:]),
                "event_count": job.next_seq - 1,
                "error": job.error,
                "output": job.output,
                "report_path": job.report_path,
                "redacted_audit_path": redacted_audit_path,
                "redacted_audit": redacted_audit,
                "assessment": assessment,
                "model": job.model,
                "environment": job.environment,
                "live_mode": job.live_mode,
                "demo": job.demo,
                "auto_triaged": job.auto_triaged,
                "archived": job.archived,
                "command_preview": job.command_preview,
                "created_at": job.created_at,
                "elapsed_seconds": elapsed,
                "token_usage": job.token_usage,
                "submission": (
                    {"type": "cve_hunt", **job.cve_hunt}
                    if job.cve_hunt else (
                        {"type": "notable", "notable": job.notable}
                        if job.notable else {
                            "type": "ad_hoc_evidence", "source_name": job.submission.source_name,
                            "byte_count": len(job.submission.evidence.encode("utf-8")),
                            "earliest": job.submission.earliest, "latest": job.submission.latest,
                            "host": job.submission.host, "user": job.submission.user,
                            "unredacted_local_copy_retained": bool(job.submission.local_evidence_path),
                        }
                    )
                ),
            }

    def _auto_runs_last_hour(self) -> int:
        cutoff = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat(timespec="seconds")
        with self._db_lock:
            if self._closed or not self._history_db.exists():
                return 0
            with contextlib.closing(sqlite3.connect(self._history_db)) as conn:
                row = conn.execute(
                    "SELECT COUNT(*) FROM auto_triage_seen WHERE environment = ? AND created_at >= ?",
                    (self.environment, cutoff),
                ).fetchone()
                return int(row[0]) if row else 0

    def _is_notable_seen_or_cooled_down(self, event_id: str, search_name: str, host: str) -> bool:
        with self.lock:
            for j in self.jobs.values():
                if j.notable and investigator.runner.first_value(j.notable, "event_id", "eventId") == event_id:
                    return True
        cooldown_cutoff = (
            datetime.now(timezone.utc) - timedelta(minutes=max(0, self.auto_triage_cooldown_minutes))
        ).isoformat(timespec="seconds")
        with self._db_lock:
            if self._closed or not self._history_db.exists():
                return False
            with contextlib.closing(sqlite3.connect(self._history_db)) as conn:
                seen = conn.execute(
                    "SELECT 1 FROM auto_triage_seen WHERE event_id = ?",
                    (event_id,),
                ).fetchone()
                if seen:
                    return True
                if self.auto_triage_cooldown_minutes > 0 and search_name and host:
                    recent = conn.execute(
                        "SELECT 1 FROM auto_triage_seen WHERE environment = ? AND search_name = ? AND host = ? AND created_at >= ?",
                        (self.environment, search_name, host, cooldown_cutoff),
                    ).fetchone()
                    if recent:
                        return True
        return False

    def _record_auto_triage_seen(self, event_id: str, search_name: str, host: str, job_id: str) -> None:
        with self._db_lock:
            if self._closed or not self._history_db.exists():
                return
            with contextlib.closing(sqlite3.connect(self._history_db)) as conn, conn:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO auto_triage_seen (event_id, environment, search_name, host, job_id, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (event_id, self.environment, search_name, host, job_id, _utc_iso()),
                )
                conn.commit()

    @staticmethod
    def _urgency_meets_min(urgency: str, minimum: str) -> bool:
        norm_min = (minimum or "medium").strip().lower()
        if norm_min == "all":
            return True
        norm_u = (urgency or "").strip().lower()
        if norm_min == "high":
            return norm_u in {"high", "critical"}
        # medium+
        return norm_u in {"", "medium", "high", "critical"}

    def auto_triage_status(self) -> dict[str, Any]:
        with self.lock:
            return {
                "enabled": self.auto_triage_enabled,
                "interval_seconds": self.auto_triage_interval_seconds,
                "min_urgency": self.auto_triage_min_urgency,
                "cooldown_minutes": self.auto_triage_cooldown_minutes,
                "max_per_hour": self.auto_triage_max_per_hour,
                "model": self.auto_triage_model,
                "last_poll_at": self.auto_triage_last_poll_at,
                "last_note": self.auto_triage_last_note,
                "active_job_id": self.auto_triage_active_job_id,
                "runs_last_hour": self._auto_runs_last_hour(),
            }

    def configure_auto_triage(self, payload: dict[str, Any]) -> dict[str, Any]:
        enabled = bool(payload.get("enabled"))
        interval = int(payload.get("interval_seconds", self.auto_triage_interval_seconds))
        if not 60 <= interval <= 3600:
            raise ValueError("interval_seconds must be between 60 and 3600.")
        min_urgency = str(payload.get("min_urgency", self.auto_triage_min_urgency)).strip().lower()
        if min_urgency not in {"all", "medium", "high"}:
            raise ValueError("min_urgency must be all, medium, or high.")
        cooldown = int(payload.get("cooldown_minutes", self.auto_triage_cooldown_minutes))
        if not 0 <= cooldown <= 1440:
            raise ValueError("cooldown_minutes must be between 0 and 1440.")
        max_per_hour = int(payload.get("max_per_hour", self.auto_triage_max_per_hour))
        if not 1 <= max_per_hour <= 60:
            raise ValueError("max_per_hour must be between 1 and 60.")
        model = str(payload.get("model", self.auto_triage_model) or "").strip()
        if model and not is_valid_model_id(model):
            raise ValueError("Unsupported model for auto-triage.")
        with self.lock:
            was_enabled = self.auto_triage_enabled
            self.auto_triage_enabled = enabled
            self.auto_triage_interval_seconds = interval
            self.auto_triage_min_urgency = min_urgency
            self.auto_triage_cooldown_minutes = cooldown
            self.auto_triage_max_per_hour = max_per_hour
            if model:
                self.auto_triage_model = model
            self.auto_triage_last_note = "Enabled; waiting for next poll" if enabled else "Off"
        if enabled and not was_enabled:
            self._auto_triage_wake.set()
        return self.auto_triage_status()

    def run_auto_triage_tick(self) -> str | None:
        if not self._auto_triage_tick_lock.acquire(blocking=False):
            return None
        try:
            return self._run_auto_triage_tick_locked()
        finally:
            self._auto_triage_tick_lock.release()

    def _run_auto_triage_tick_locked(self) -> str | None:
        if self._closed or not self.auto_triage_enabled:
            return None
        if not investigator.runner.splunk_connected(self.environment):
            with self.lock:
                self.auto_triage_last_note = "Paused (local mode — no Splunk target)"
            return None
        with self.lock:
            if any(j.state == "running" for j in self.jobs.values()):
                self.auto_triage_last_note = "Waiting for active investigation to finish"
                return None
        if self._auto_runs_last_hour() >= self.auto_triage_max_per_hour:
            with self.lock:
                self.auto_triage_last_note = f"Hourly cap reached ({self.auto_triage_max_per_hour}/hr)"
            return None
        with self.lock:
            self.auto_triage_last_poll_at = _local_clock()
        try:
            notables = self.list_notables(force_refresh=True, status="open")
        except Exception as exc:
            with self.lock:
                self.auto_triage_last_note = f"Poll error: {_friendly_splunk_error(str(exc))}"
            return None
        chosen: dict[str, Any] | None = None
        for row in notables:
            status_val = investigator.runner.first_value(row, "status_label", "status").strip().lower()
            if status_val and status_val != "new":
                continue
            urgency = investigator.runner.first_value(row, "urgency")
            if not self._urgency_meets_min(urgency, self.auto_triage_min_urgency):
                continue
            event_id = investigator.runner.first_value(row, "event_id", "eventId")
            if not event_id:
                continue
            search_name = investigator.runner.first_value(row, "search_name", "rule_name", "rule_title")
            host = investigator.runner.notable_host(row)
            if self._is_notable_seen_or_cooled_down(event_id, search_name, host):
                continue
            chosen = row
            break
        if not chosen:
            with self.lock:
                self.auto_triage_last_note = f"Idle · No new eligible notables at {self.auto_triage_last_poll_at}"
            return None
        event_id = investigator.runner.first_value(chosen, "event_id", "eventId")
        search_name = investigator.runner.first_value(chosen, "search_name", "rule_name", "rule_title")
        host = investigator.runner.notable_host(chosen)
        job_id = self.stage_notable(chosen)
        with self.lock:
            job = self.jobs[job_id]
            job.auto_triaged = True
            chosen_model = self.auto_triage_model if is_valid_model_id(self.auto_triage_model) else default_model_id()
            self.auto_triage_active_job_id = job_id
            self.auto_triage_last_note = f"Auto-triaging {search_name or event_id} ({chosen_model})"
        self._record_auto_triage_seen(event_id, search_name, host, job_id)
        self._persist_job(job_id)
        self.start_job(job_id, model=chosen_model, live=True)
        return job_id

    def _auto_triage_loop(self) -> None:
        while not self._stop_event.is_set():
            if self.auto_triage_enabled:
                try:
                    self.run_auto_triage_tick()
                except Exception as exc:
                    with self.lock:
                        self.auto_triage_last_note = f"Auto-triage error: {str(exc)[:100]}"
            wait_seconds = self.auto_triage_interval_seconds if self.auto_triage_enabled else 5
            self._auto_triage_wake.wait(wait_seconds)
            self._auto_triage_wake.clear()


def _friendly_splunk_error(raw: str) -> str:
    """Turn noisy PowerShell/HTTP stack traces into concise, actionable messages."""
    text = str(raw or "").strip()
    lowered = text.lower()
    if "trust relationship for the ssl/tls" in lowered or "secure channel" in lowered:
        return (
            "Splunk TLS handshake failed (transient F5/CAC/proxy reset). "
            "Click Refresh to retry; if it persists, open Splunk Cloud ES once in Edge."
        )
    if "timed out" in lowered or "timeout" in lowered:
        return "Splunk search timed out waiting on Cloud ES. Click Refresh to retry."
    if "read-host" in lowered or "nonInteractive" in lowered or "noninteractive" in lowered:
        return (
            "Splunk username is missing for non-interactive PowerShell. "
            "Set SPLUNK_CLOUD_USERNAME in .env and restart."
        )
    if "401" in lowered or "unauthorized" in lowered or "login failed" in lowered:
        return "Splunk authentication failed. Check your CAC session or SPLUNK_CLOUD_USERNAME in .env, then retry."
    if "certificate" in lowered or "cac" in lowered:
        return "CAC smartcard certificate was not available or needs re-selection. Check your smartcard and click Refresh."
    # Strip PowerShell CategoryInfo / FullyQualifiedErrorId / tilde lines.
    cleaned_lines = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("+ ~") or s.startswith("+ CategoryInfo") or s.startswith("+ FullyQualifiedErrorId") or s.startswith("At C:\\"):
            continue
        cleaned_lines.append(s)
    return " ".join(cleaned_lines[:2])[:260] or "Splunk request failed. Click Refresh to retry."


def _parse_token_usage_line(line: str) -> dict[str, Any] | None:
    if not line.startswith("[runner] Token usage (API):"):
        return None
    data: dict[str, Any] = {"source": "api"}
    for key, val in re.findall(r"\b(turn_in|turn_out|turn_total|session_in|session_out|session_total|calls|context_window)=([^\s]+)", line):
        if val.isdigit():
            data[key] = int(val)
        elif val.lower() in {"unknown", "none", "n/a"}:
            data[key] = None
        else:
            data[key] = val
    return data if len(data) > 1 else None


def progress_from_output(line: str, current: int) -> tuple[str, int]:
    """Translate runner milestones into conservative UI progress, capped before completion."""
    if line.startswith("Investigation database ID:"):
        return "Creating local investigation record", max(current, 15)
    if line.startswith("Using executable contract:"):
        return "Loading registered investigation playbook", max(current, 25)
    if line.startswith("[runner] Running Turn-0"):
        return "Running Turn-0 correlation search bootstrap", max(current, 18)
    if line.startswith("[runner] Running initial query"):
        match = re.search(r"(\d+)/(\d+):\s*(.+)$", line)
        if match:
            idx, total, desc = match.groups()
            pct = min(44, 28 + int(16 * int(idx) / max(1, int(total))))
            return f"Initial query {idx}/{total}: {desc}", max(current, pct)
        return "Collecting initial playbook evidence", max(current, 32)
    if line.startswith("=== SEARCH:"):
        name = line.strip("= ").replace("SEARCH:", "").strip()
        return f"Executing Splunk search: {name}", max(current, 22)
    if line.startswith("Evidence delta:"):
        return "Collecting initial evidence", max(current, 40)
    if line.startswith("[runner] Requesting Gateway decision"):
        match = re.search(r"turn (\d+)/(\d+)", line)
        if match:
            turn, maximum = map(int, match.groups())
            return f"Waiting on Gateway planner (turn {turn}/{maximum})", max(current, min(88, 42 + turn * 9))
        return "Waiting on Gateway planner", max(current, 48)
    if line.startswith("=== AUTO TURN"):
        match = re.search(r"(\d+)/(\d+)", line)
        if match:
            turn, maximum = map(int, match.groups())
            return f"Running automated evidence pivot {turn} of {maximum}", max(current, min(90, 45 + turn * 9))
        return "Running automated evidence pivots", max(current, 50)
    if line.startswith("AUTONOMOUS CONCLUSION") or line.startswith("=== AUTONOMOUS CONCLUSION"):
        return "Producing evidence-backed conclusion", max(current, 95)
    if line.startswith("[web] Process launched") or line.startswith("[web] PID "):
        return "Investigator process launched; waiting for first output", max(current, 10)
    return ("Collecting and evaluating approved evidence", max(current, 10))


def validate_submission(payload: dict[str, Any]) -> Submission:
    """Validate browser input before it is staged or sent to the CLI pipeline."""
    evidence = str(payload.get("evidence") or "")
    source_name = str(payload.get("source_name") or "pasted-evidence.log")
    earliest = str(payload.get("earliest") or "")
    latest = str(payload.get("latest") or "")
    host = str(payload.get("host") or "")
    user = str(payload.get("user") or "")
    retain_unredacted_local_copy = bool(payload.get("retain_unredacted_local_copy"))
    if not evidence.strip():
        raise ValueError("Paste evidence or select a supported log file.")
    if len(evidence.encode("utf-8")) > investigator.AD_HOC_MAX_INPUT_BYTES:
        raise ValueError(f"Evidence exceeds the {investigator.AD_HOC_MAX_INPUT_BYTES:,}-byte limit.")
    if Path(source_name).suffix.lower() not in SUPPORTED_EXTENSIONS:
        raise ValueError("Supported files are .json, .jsonl, .csv, .txt, and .log.")
    if not earliest or not latest:
        raise ValueError("Both earliest and latest are required for a bounded investigation.")
    investigator.normalize_ad_hoc_bound(earliest)
    investigator.normalize_ad_hoc_bound(latest)
    if len(host) > MAX_METADATA_LENGTH or len(user) > MAX_METADATA_LENGTH:
        raise ValueError("Host and user context must be at most 1,000 characters.")
    return Submission(
        investigator.redact_ad_hoc_text(evidence), source_name, earliest, latest, host, user,
        retain_unredacted_local_copy,
    )


PAGE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Splunk Evidence Investigator — Live Console</title>
<style>
:root{
  --bg:#070b14;--surface:#0d1424;--panel:#131d31;--panel-hover:#182540;--border:rgba(148,163,184,.16);--border-strong:rgba(148,163,184,.28);
  --text:rgba(241,245,249,.92);--muted:rgba(148,163,184,.88);--accent:#38bdf8;--accent-strong:#0284c7;
  --ok:#34d399;--warn:#fbbf24;--err:#fb7185;--term-bg:#050914;
}
*{box-sizing:border-box;scrollbar-width:thin;scrollbar-color:#334155 #090e1a}
*::-webkit-scrollbar{width:8px;height:8px}
*::-webkit-scrollbar-track{background:#090e1a;border-radius:6px}
*::-webkit-scrollbar-thumb{background:#334155;border-radius:6px;border:1px solid #090e1a}
*::-webkit-scrollbar-thumb:hover{background:#475569}
html,body{max-width:100%;overflow-x:hidden}
body{margin:0;background:var(--bg);color:var(--text);font:13.5px/1.48 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;-webkit-font-smoothing:antialiased}
header{position:sticky;top:0;z-index:100;background:rgba(11,17,32,.92);backdrop-filter:blur(10px);border-bottom:1px solid var(--border);padding:.55rem 1.25rem;display:flex;flex-wrap:wrap;gap:.85rem;align-items:center;justify-content:space-between}
header .brand{display:flex;align-items:baseline;gap:.65rem;white-space:nowrap}
header h1{margin:0;font-size:1.05rem;font-weight:700;letter-spacing:-.01em;color:#f1f5f9}
header p{margin:0;color:var(--muted);font-size:.76rem}
.badges{display:flex;flex-wrap:wrap;gap:.5rem;align-items:center}
.env-switch{display:flex;align-items:center;gap:.45rem;min-width:12rem}
.env-switch span{font-size:.66rem;color:var(--muted);text-transform:uppercase;letter-spacing:.05em;font-weight:700}
.env-switch select{width:auto;min-width:9.5rem;background:#090f1d;color:var(--text);border:1px solid var(--border-strong);border-radius:7px;padding:.3rem .55rem;font-size:.78rem;font-weight:600}
.env-switch select:focus{outline:none;border-color:var(--accent)}
.badge{font-size:.72rem;padding:.24rem .6rem;border-radius:999px;border:1px solid var(--border);background:rgba(15,23,42,.85);color:var(--text);font-weight:600;white-space:nowrap}
.badge.ok{border-color:rgba(16,185,129,.4);color:#6ee7b7;background:rgba(6,78,59,.35)}
.badge.warn{border-color:rgba(245,158,11,.45);color:#fde68a;background:rgba(120,53,15,.35)}
.badge.ro{border-color:rgba(56,189,248,.4);color:#7dd3fc;background:rgba(7,89,133,.35)}
main{max-width:1920px;width:100%;margin:0 auto;padding:.9rem 1.25rem 1.5rem;display:grid;grid-template-columns:minmax(320px,400px) minmax(0,1fr);gap:.95rem;align-items:start;overflow-x:hidden}
main.cve-wide{max-width:1920px;grid-template-columns:minmax(480px,1fr) minmax(480px,1.05fr)}
main.console-hidden{grid-template-columns:minmax(0,1fr)}
#investigationConsoleCard[hidden]{display:none}
.badge.running-jump{cursor:pointer;border-color:rgba(56,189,248,.5);color:#bae6fd;background:rgba(12,74,110,.45)}
.badge.running-jump:hover{border-color:#38bdf8;background:rgba(14,116,144,.55)}
@media(max-width:1280px){main.cve-wide{grid-template-columns:1fr}}
@media(max-width:980px){main{grid-template-columns:1fr}}
.card{background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:.85rem 1rem;min-width:0;max-width:100%}
.card h2{margin:0 0 .65rem;font-size:.92rem;font-weight:700;color:#f1f5f9;display:flex;align-items:center;justify-content:space-between;gap:.5rem}
.card h3{margin:.85rem 0 .45rem;font-size:.86rem;color:#cbd5e1}
.banner-warn{max-width:1920px;width:calc(100% - 2.5rem);background:rgba(120,53,15,.22);border:1px solid rgba(245,158,11,.4);border-radius:8px;padding:.4rem .85rem;margin:.65rem auto 0;font-size:.8rem;color:#fde68a;display:none}
.banner-warn summary{cursor:pointer;font-weight:600;color:#fde68a;list-style:none}
.banner-warn summary::-webkit-details-marker{display:none}
.banner-warn ul{margin:.4rem 0 .15rem 1.1rem;padding:0}
.tabs{display:flex;flex-wrap:nowrap;gap:.28rem;margin:0;padding:.22rem;background:#090e1a;border:1px solid var(--border);border-radius:8px;overflow-x:auto}
.tab{background:transparent;color:var(--muted);border:1px solid transparent;padding:.34rem .72rem;border-radius:6px;cursor:pointer;font-weight:600;font-size:.78rem;text-align:center;white-space:nowrap;transition:background .12s,color .12s,border-color .12s}
.tab:hover{color:#f1f5f9;background:rgba(148,163,184,.08)}
.tab.active{background:var(--accent-strong);color:#fff;border-color:rgba(56,189,248,.5)}
.ws-tabs{display:flex;gap:.35rem;border-bottom:1px solid var(--border);margin:.6rem 0 .7rem;padding-bottom:.45rem;flex-wrap:wrap;align-items:center;justify-content:space-between}
.ws-tab-group{display:flex;gap:.3rem;flex-wrap:wrap}
.ws-tab{background:transparent;color:var(--muted);border:1px solid transparent;border-radius:6px;padding:.32rem .72rem;font-size:.79rem;font-weight:600;cursor:pointer}
.ws-tab:hover{color:#f1f5f9;background:rgba(148,163,184,.09)}
.ws-tab.active{background:var(--panel);color:#f8fafc;border-color:var(--border-strong)}
.ws-tab .ws-dot{display:inline-block;width:6px;height:6px;border-radius:50%;background:var(--ok);margin-left:.35rem;vertical-align:middle}
.model-strip{margin:0 0 .65rem;padding:.4rem .6rem;background:#090f1d;border:1px solid var(--border);border-radius:8px}
.model-strip>summary{cursor:pointer;font-size:.76rem;color:var(--muted);font-weight:600;list-style:none;display:flex;align-items:center;justify-content:space-between;gap:.4rem}
.model-strip>summary::-webkit-details-marker{display:none}
.model-strip[open]>summary{margin-bottom:.5rem;color:#e2e8f0}
.action-toolbar{display:flex;flex-wrap:wrap;gap:.4rem;align-items:center;margin:.55rem 0 .65rem;padding:.5rem .65rem;background:rgba(15,23,42,.75);border:1px solid var(--border);border-radius:8px}
.action-toolbar .spacer{flex:1}
label{display:block;font-size:.8rem;color:#cbd5e1;margin:.55rem 0 .2rem;font-weight:600}
textarea,input[type=text],input[type=file],select{width:100%;max-width:100%;background:#0b1220;color:var(--text);border:1px solid var(--border);border-radius:6px;padding:.5rem .65rem;font:inherit}
select{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
input[type=file]{padding:.35rem .5rem;font-size:.82rem;color:var(--muted)}
input[type=file]::file-selector-button{background:var(--panel);color:var(--text);border:1px solid var(--border);border-radius:5px;padding:.35rem .75rem;margin-right:.65rem;cursor:pointer;font-weight:600;font-size:.8rem;transition:background .15s}
input[type=file]::file-selector-button:hover{background:#1e293b}
textarea{min-height:10rem;font-family:Consolas,ui-monospace,monospace;font-size:.82rem;resize:vertical}
.row{display:grid;grid-template-columns:1fr 1fr;gap:.65rem}
.check{display:flex;align-items:flex-start;gap:.5rem;margin:.6rem 0;font-weight:400;color:var(--muted);font-size:.82rem}
.check input{width:15px;height:15px;margin-top:.15rem;flex-shrink:0;accent-color:var(--accent)}
.btn-row{display:flex;flex-wrap:wrap;gap:.5rem;margin-top:.85rem}
button{background:var(--accent-strong);color:#fff;border:1px solid transparent;border-radius:6px;padding:.52rem .9rem;cursor:pointer;font-weight:600;font-size:.84rem;transition:opacity .15s,background .15s}
button:hover{background:#0369a1}
button:disabled{opacity:.45;cursor:not-allowed}
button.secondary{background:var(--panel);color:var(--text);border-color:var(--border)}
button.secondary:hover{background:#1e293b}
button.danger{background:#9f1239}
button.danger:hover{background:#be123c}
button.success{background:#047857}
button.success:hover{background:#059669}
button.xs{padding:.25rem .55rem;font-size:.75rem}
.muted{color:var(--muted);font-size:.82rem}
pre.box{background:#0b1220;border:1px solid var(--border);border-radius:6px;padding:.75rem;overflow:auto;max-height:14rem;white-space:pre-wrap;font:12px/1.45 Consolas,ui-monospace,monospace;margin:.4rem 0}
.review-box{margin-top:1rem;padding:.85rem;border-radius:8px;border:1px solid #0369a1;background:rgba(7,89,133,.16)}
.progress-wrap{margin:.6rem 0}
.progress-meta{display:flex;justify-content:space-between;align-items:center;font-size:.83rem;margin-bottom:.35rem;gap:.5rem}
.progress{height:1rem;background:#0b1220;border:1px solid var(--border);border-radius:999px;overflow:hidden}
.token-bar{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:.5rem;margin:-.15rem 0 .65rem;padding:.35rem .6rem;background:#0b1220;border:1px solid var(--border);border-radius:6px;font-size:.76rem;color:var(--muted);font-family:Consolas,ui-monospace,monospace}
.token-bar strong{color:#e2e8f0}
.compare-card{margin-top:.85rem;padding:.85rem;border-radius:8px;border:1px solid #1e3a5f;background:rgba(15,23,42,.75)}
.compare-head{display:flex;align-items:center;justify-content:space-between;gap:.5rem;margin-bottom:.6rem}
.compare-grid{display:grid;grid-template-columns:1fr 1fr;gap:.75rem}
@media(max-width:780px){.compare-grid{grid-template-columns:1fr}}
.compare-col{background:#0b1220;border:1px solid var(--border);border-radius:6px;padding:.65rem}
.compare-col h4{margin:0 0 .45rem;font-size:.82rem;color:#cbd5e1}
.pill.match{background:rgba(6,95,70,.35);color:#6ee7b7;border:1px solid #047857}
.pill.diff{background:rgba(120,53,15,.35);color:#fde68a;border:1px solid #92400e}
.pill.compare{background:rgba(7,89,133,.35);color:#7dd3fc;border:1px solid #0369a1}
.auto-triage-box{background:#0b1220;border:1px solid var(--border);border-radius:6px;padding:.55rem .65rem;margin:.4rem 0 .6rem}
.auto-triage-grid{display:grid;grid-template-columns:1fr 1fr 70px;gap:.45rem;margin-top:.35rem}
.auto-triage-grid label{margin:0 0 .15rem;font-size:.72rem}
.auto-triage-grid select,.auto-triage-grid input{padding:.3rem .4rem;font-size:.78rem}
.progress>div{height:100%;background:linear-gradient(90deg,#0284c7,#38bdf8);color:#04121f;font-size:.73rem;font-weight:700;text-align:center;line-height:1rem;transition:width .25s ease}
.progress>div.done{background:linear-gradient(90deg,#059669,#34d399)}
.progress>div.fail{background:linear-gradient(90deg,#be123c,#fb7185);color:#fff}
.term-shell{border:1px solid #334155;border-radius:8px;overflow:hidden;background:var(--term-bg);margin-top:.75rem}
.term-bar{background:#0f172a;border-bottom:1px solid #1e293b;padding:.45rem .7rem;display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:.5rem}
.term-title{display:flex;align-items:center;gap:.45rem;font:600 .8rem Consolas,ui-monospace,monospace;color:#cbd5e1}
.dot{width:9px;height:9px;border-radius:50%;display:inline-block;background:#475569}
.dot.live{background:#22c55e;box-shadow:0 0 8px #22c55e}
.dot.err{background:#f43f5e}
.term-controls{display:flex;flex-wrap:wrap;gap:.35rem;align-items:center}
.term-controls input[type=text]{width:140px;padding:.22rem .45rem;font-size:.75rem;margin:0}
.terminal{height:calc(100vh - 280px);min-height:22rem;max-height:42rem;overflow-y:auto;padding:.75rem .9rem;font:12.5px/1.48 Consolas,"Cascadia Mono",ui-monospace,monospace;background:var(--term-bg);color:#e2e8f0}
.term-empty{color:#64748b;font-style:italic;padding:.35rem 0}
.tline{white-space:pre-wrap;word-break:break-word;margin:0}
.tline .ts{color:#475569;margin-right:.55rem;user-select:none}
.tline.cmd{color:#38bdf8;font-weight:700}
.tline.meta{color:#94a3b8}
.tline.banner{color:#fbbf24;font-weight:700;margin-top:.45rem}
.tline.spl{color:#7dd3fc}
.tline.highlight{color:#34d399;font-weight:600}
.tline.row{color:#bbf7d0}
.tline.error{color:#fb7185;font-weight:600}
.assessment-card{margin-top:0;padding:.85rem .95rem;border-radius:8px;border:1px solid rgba(16,185,129,.35);background:rgba(6,78,59,.14);display:block}
.assessment-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:.6rem;margin:.6rem 0}
.kv{background:rgba(15,23,42,.7);border:1px solid var(--border);border-radius:6px;padding:.5rem .65rem}
.kv small{display:block;color:var(--muted);font-size:.72rem;text-transform:uppercase;letter-spacing:.04em}
.kv strong{font-size:.9rem;color:#f8fafc}
.history-list,.notable-list{display:flex;flex-direction:column;gap:.4rem;max-height:26rem;overflow-y:auto}
.history-item,.notable-item{display:flex;flex-direction:column;gap:.38rem;padding:.52rem .65rem;border:1px solid var(--border);border-radius:7px;background:#0b1220;cursor:pointer;font-size:.8rem;text-align:left;width:100%}
.history-actions{display:flex;align-items:center;gap:.35rem;flex-wrap:wrap;justify-content:flex-end}
.pill.tuning{background:rgba(245,158,11,.18);color:#fde68a;border:1px solid rgba(245,158,11,.45)}
.history-item:hover,.notable-item:hover{border-color:rgba(56,189,248,.55);background:#122038}
.history-item.active,.notable-item.active{border-color:#38bdf8;border-left:4px solid #38bdf8;background:linear-gradient(90deg,rgba(14,116,144,.28),rgba(22,42,74,.9));box-shadow:0 0 0 1px rgba(56,189,248,.45)}
.history-item.active strong,.notable-item.active strong{color:#7dd3fc}
.pill.viewing{display:none;background:rgba(56,189,248,.22);color:#bae6fd;border:1px solid rgba(56,189,248,.6)}
.history-item.active .pill.viewing,.notable-item.active .pill.viewing{display:inline-block}
.pill{font-size:.7rem;padding:.12rem .45rem;border-radius:999px;font-weight:700;text-transform:uppercase}
.pill.running{background:#0369a1;color:#e0f2fe}
.pill.completed{background:#065f46;color:#d1fae5}
.pill.failed,.pill.cancelled{background:#881337;color:#ffe4e6}
.pill.review{background:#334155;color:#e2e8f0}
details{margin-top:.75rem}
summary{cursor:pointer;color:var(--muted);font-size:.82rem}
.cve-table-wrap{max-height:26rem;overflow:auto;border:1px solid var(--border);border-radius:6px;background:#0b1220;margin-top:.5rem}
.cve-table{width:100%;border-collapse:collapse;font-size:.82rem}
.cve-table th,.cve-table td{padding:.5rem .65rem;border-bottom:1px solid rgba(51,65,85,.5);text-align:left;vertical-align:top}
.cve-table th{position:sticky;top:0;background:#111c2f;color:var(--muted);font-weight:700;cursor:pointer;user-select:none;white-space:nowrap}
.cve-table td.cve-nowrap{white-space:nowrap}
.cve-table tr:hover td{background:rgba(56,189,248,.08);cursor:pointer}
.cve-search-row{display:flex;gap:.5rem;margin-top:.5rem;align-items:center}
.cve-search-row input{flex:1;margin:0;width:100%;background:#0b1220;color:var(--text);border:1px solid var(--border);border-radius:6px;padding:.45rem .65rem;font:inherit;font-size:.82rem}
.cve-search-row input:focus{outline:none;border-color:var(--accent)}
.kev-pill{display:inline-block;padding:.1rem .4rem;border-radius:999px;font-size:.66rem;font-weight:700;background:#7f1d1d;color:#fecaca}
.os-pill{display:inline-block;padding:.1rem .4rem;border-radius:999px;font-size:.66rem;font-weight:700;background:#78350f;color:#fde68a;margin-left:.25rem}
.cvss-pill{display:inline-block;padding:.1rem .4rem;border-radius:999px;font-size:.66rem;font-weight:700;background:#1e293b;color:#e2e8f0}
.cve-modal-backdrop{position:fixed;inset:0;background:rgba(2,6,23,.75);display:flex;align-items:center;justify-content:center;z-index:1000;padding:1rem}
.cve-modal-backdrop[hidden]{display:none}
.cve-modal{background:#0f172a;border:1px solid var(--border);border-radius:10px;max-width:520px;width:100%;padding:1.1rem;box-shadow:0 20px 50px rgba(0,0,0,.5)}
.cve-modal input[type="number"]{width:100%;background:#0b1220;color:var(--text);border:1px solid var(--border);border-radius:6px;padding:.45rem .65rem;font:inherit;font-size:.82rem}
.cve-modal input[type="number"]:focus{outline:none;border-color:var(--accent)}
.cve-modal h3{margin:0 0 .35rem;font-size:1rem}
.cve-report{margin-top:.9rem;padding:1rem 1.1rem;border-radius:10px;border:1px solid var(--border);background:rgba(11,18,32,.92)}
.cve-report.sev-CRITICAL{border-color:#e11d48;background:rgba(136,19,55,.14)}
.cve-report.sev-HIGH{border-color:#d97706;background:rgba(120,53,15,.14)}
.cve-report.sev-MEDIUM{border-color:#0284c7;background:rgba(12,74,110,.14)}
.cve-report.sev-LOW{border-color:#059669;background:rgba(6,78,59,.14)}
.cve-report-head{display:flex;justify-content:space-between;align-items:flex-start;gap:.75rem;flex-wrap:wrap;padding-bottom:.65rem;border-bottom:1px solid rgba(51,65,85,.55)}
.cve-kpi-grid{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:.5rem;margin:.75rem 0}
@media(max-width:720px){.cve-kpi-grid{grid-template-columns:repeat(2,minmax(0,1fr))}}
.cve-kpi{background:rgba(15,23,42,.85);border:1px solid var(--border);border-radius:7px;padding:.5rem .65rem}
.cve-kpi small{display:block;color:var(--muted);font-size:.66rem;text-transform:uppercase;letter-spacing:.04em;margin-bottom:.15rem}
.cve-kpi strong{font-size:.86rem;color:#f8fafc;display:block;line-height:1.25}
.cve-kpi span{display:block;font-size:.7rem;color:var(--muted)}
.cve-section{margin-top:.75rem;padding-top:.65rem;border-top:1px solid rgba(51,65,85,.4)}
.cve-section h4{margin:0 0 .3rem;font-size:.74rem;text-transform:uppercase;letter-spacing:.05em;color:#93c5fd}
.cve-section p{margin:0;font-size:.82rem;line-height:1.5;color:#e2e8f0}
.cve-section ul{margin:.25rem 0 0;padding-left:1.15rem;font-size:.81rem;line-height:1.45;color:#e2e8f0}
.cve-section li{margin-bottom:.25rem}
.cve-two-col{display:grid;grid-template-columns:1fr 1fr;gap:1rem;margin-top:.75rem;padding-top:.65rem;border-top:1px solid rgba(51,65,85,.4)}
.cve-two-col .cve-section{margin-top:0;padding-top:0;border-top:none}
@media(max-width:720px){.cve-two-col{grid-template-columns:1fr}}
.cve-accordion{margin-top:.55rem;border:1px solid var(--border);border-radius:8px;background:rgba(15,23,42,.55);padding:.4rem .6rem}
.cve-accordion>summary{cursor:pointer;font-size:.78rem;font-weight:600;color:#cbd5e1;user-select:none;padding:.15rem 0}
.cve-accordion[open]>summary{margin-bottom:.4rem}
.sev-badge{display:inline-block;padding:.12rem .48rem;border-radius:999px;font-size:.68rem;font-weight:700;letter-spacing:.04em;margin-right:.4rem}
.sev-badge.CRITICAL{background:#be123c;color:#ffe4e6}
.sev-badge.HIGH{background:#b45309;color:#fef3c7}
.sev-badge.MEDIUM{background:#0369a1;color:#e0f2fe}
.sev-badge.LOW{background:#047857;color:#d1fae5}
.tline.cve-block{display:block;margin:.2rem 0;line-height:1.45;white-space:pre-wrap;word-break:break-word}
.tline.cve-block .ts{margin-right:.5rem}
.assign-box{margin-top:.65rem;padding:.6rem .75rem;border:1px solid #1e3a5f;background:#0b1322;border-radius:8px}
.assign-row{display:flex;gap:.45rem;align-items:end;flex-wrap:wrap;margin-top:.35rem}
.assign-row>div{flex:1;min-width:110px}
.assign-row input,.assign-row select{margin-top:.2rem}
.rule-editor-card{margin-top:.85rem;border:1px solid var(--border-strong);background:#09111f;border-radius:10px;padding:.75rem .9rem;min-width:0;max-width:100%;overflow:hidden}
.rule-editor-card>summary{cursor:pointer;font-weight:700;color:#93c5fd;font-size:.9rem;list-style:none;display:flex;align-items:center;justify-content:space-between;gap:.5rem;min-width:0}
.rule-editor-card>summary::-webkit-details-marker{display:none}
.rule-spl-area{width:100%;max-width:100%;min-width:0;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.77rem;line-height:1.5;background:#050a14;color:#e2e8f0;border:1px solid #26354d;border-radius:8px;padding:.6rem .75rem;resize:vertical;min-height:9rem;max-height:26rem;white-space:pre-wrap;overflow-wrap:anywhere;word-break:break-word;overflow-x:hidden;overflow-y:auto;tab-size:2;box-sizing:border-box}
.spl-zoomable{cursor:zoom-in;transition:border-color .15s,box-shadow .15s}
.spl-zoomable:hover{border-color:rgba(56,189,248,.6);box-shadow:0 0 0 1px rgba(56,189,248,.22)}
.rule-spl-area:focus{outline:none;border-color:#38bdf8;box-shadow:0 0 0 2px rgba(56,189,248,.18)}
.diff-view{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.76rem;line-height:1.42;background:#050a14;border:1px solid #26354d;border-radius:8px;padding:.55rem .7rem;overflow:auto;max-height:18rem;margin:.35rem 0 .6rem}
.diff-line{white-space:pre-wrap;word-break:break-word;padding:0 .35rem;border-radius:3px}
.diff-add{background:rgba(16,185,129,.16);color:#6ee7b7}
.diff-del{background:rgba(244,63,94,.16);color:#fda4af}
.diff-hunk{color:#93c5fd;font-weight:600;margin-top:.2rem}
.diff-ctx{color:#94a3b8}
.approval-bar{display:flex;align-items:center;justify-content:space-between;gap:.75rem;flex-wrap:wrap;margin-top:.65rem;padding:.55rem .7rem;border:1px solid #3f3f46;background:#0d1424;border-radius:8px}
.approval-bar[hidden]{display:none}
.approval-bar label{margin:0;display:flex;align-items:center;gap:.45rem;color:#fcd34d;font-size:.82rem;font-weight:600;cursor:pointer}
.btn-approve{background:#059669;color:#ecfdf5;border:1px solid #10b981;font-weight:700}
.btn-approve:disabled{background:#1f2937;color:#6b7280;border-color:#374151;cursor:not-allowed}
.spl-modal-backdrop{position:fixed;inset:0;background:rgba(2,6,23,.82);z-index:9999;display:flex;align-items:center;justify-content:center;padding:1rem}
.spl-modal-backdrop[hidden]{display:none}
.spl-modal{width:min(96vw,1440px);height:92vh;display:flex;flex-direction:column;background:#0b1220;border:1px solid #334155;border-radius:12px;box-shadow:0 24px 60px rgba(0,0,0,.6);overflow:hidden}
.spl-modal-head{display:flex;align-items:center;justify-content:space-between;gap:.75rem;padding:.7rem 1rem;border-bottom:1px solid #1e293b;background:#0f172a}
.spl-modal-body{flex:1;overflow:auto;padding:.9rem 1rem;display:flex;flex-direction:column;gap:.75rem}
.spl-modal-grid{display:grid;grid-template-columns:1fr 1fr;gap:.85rem;flex:1;min-height:0}
@media(max-width:980px){.spl-modal-grid{grid-template-columns:1fr}}
.spl-modal-col{display:flex;flex-direction:column;gap:.4rem;min-height:0}
.spl-modal-col textarea{flex:1;min-height:14rem}
.spl-modal-foot{display:flex;align-items:center;justify-content:space-between;gap:.75rem;flex-wrap:wrap;padding:.7rem 1rem;border-top:1px solid #1e293b;background:#0f172a}
.spl-split-grid{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:.75rem;margin-top:.45rem;align-items:stretch;min-width:0}
@media(max-width:1100px){.spl-split-grid{grid-template-columns:minmax(0,1fr)}}
.spl-split-col{display:flex;flex-direction:column;gap:.35rem;min-width:0;max-width:100%}
.spl-split-col textarea{flex:1;min-width:0}
.spl-split-head{display:flex;align-items:center;justify-content:space-between;gap:.4rem;flex-wrap:wrap;font-size:.76rem;font-weight:700;color:#cbd5e1;text-transform:uppercase;letter-spacing:.04em}
.spl-area-ro{background:#070c17;color:#94a3b8;border-color:rgba(148,163,184,.14)}
.tune-banner{display:flex;align-items:center;gap:.55rem;flex-wrap:wrap;padding:.5rem .7rem;border-radius:8px;border:1px solid var(--border);background:#09111f;margin:.5rem 0;font-size:.8rem}
.tune-banner[hidden]{display:none}
.tune-pill{font-size:.67rem;font-weight:700;padding:.14rem .48rem;border-radius:999px;text-transform:uppercase;letter-spacing:.04em;white-space:nowrap}
.tune-pill.correlation{background:rgba(245,158,11,.2);color:#fde68a;border:1px solid rgba(245,158,11,.45)}
.tune-pill.drilldown{background:rgba(56,189,248,.18);color:#7dd3fc;border:1px solid rgba(56,189,248,.45)}
.tune-pill.both{background:rgba(168,85,247,.2);color:#d8b4fe;border:1px solid rgba(168,85,247,.45)}
.tune-pill.none{background:rgba(100,116,139,.2);color:#cbd5e1;border:1px solid rgba(148,163,184,.3)}
.status-msg{font-size:.78rem;margin-top:.35rem}
.status-msg.ok{color:#6ee7b7}
.status-msg.err{color:#fda4af}
.agent-chat-log{display:flex;flex-direction:column;gap:.65rem;max-height:58vh;min-height:18rem;overflow-y:auto;padding:.75rem;border:1px solid var(--border);border-radius:8px;background:#070c17}
.agent-msg{padding:.65rem .8rem;border-radius:8px;border:1px solid var(--border);max-width:85%;font-size:.86rem;line-height:1.45;white-space:pre-wrap;word-break:break-word}
.agent-msg.user{align-self:flex-end;background:rgba(37,99,235,.22);border-color:rgba(59,130,246,.4)}
.agent-msg.assistant{align-self:flex-start;background:#0f172a;border-color:rgba(148,163,184,.25)}
.agent-tool-badges{display:flex;flex-wrap:wrap;gap:.35rem;margin-bottom:.45rem}
.agent-tool-badge{font-size:.7rem;padding:.14rem .48rem;border-radius:999px;border:1px solid rgba(56,189,248,.35);background:rgba(7,89,133,.25);color:#7dd3fc}
.agent-tool-badge.err{border-color:rgba(244,63,94,.45);background:rgba(136,19,55,.25);color:#fda4af}
.agent-task-card{border:1px solid var(--border);border-radius:8px;background:#09111f;padding:.75rem .9rem;margin-bottom:.6rem;display:flex;flex-direction:column;gap:.4rem}
.agent-task-card.child{margin-left:1.5rem;border-left:2px solid rgba(56,189,248,.45)}
.agent-role-badge{font-size:.66rem;font-weight:700;padding:.12rem .45rem;border-radius:999px;text-transform:uppercase;letter-spacing:.04em;border:1px solid rgba(148,163,184,.35);color:#cbd5e1;background:rgba(30,41,59,.6)}
.agent-role-badge.manager{border-color:rgba(168,85,247,.5);color:#e9d5ff;background:rgba(88,28,135,.35)}
.agent-role-badge.analyst{border-color:rgba(56,189,248,.5);color:#bae6fd;background:rgba(12,74,110,.35)}
.agent-role-badge.triage{border-color:rgba(245,158,11,.5);color:#fde68a;background:rgba(120,53,15,.35)}
.agent-role-badge.tuning{border-color:rgba(16,185,129,.5);color:#a7f3d0;background:rgba(6,78,59,.35)}
.agent-role-badge.cve_hunt{border-color:rgba(244,63,94,.5);color:#fecdd3;background:rgba(136,19,55,.35)}
.agent-task-head{display:flex;align-items:center;justify-content:space-between;gap:.6rem;flex-wrap:wrap}
.agent-task-payload{font-family:Consolas,monospace;font-size:.74rem;background:#050912;border:1px solid rgba(148,163,184,.18);border-radius:6px;padding:.45rem .6rem;white-space:pre-wrap;word-break:break-word;margin:0}
.agent-tools-box{border:1px solid var(--border);border-radius:8px;background:#09111f;padding:.45rem .65rem;margin-bottom:.5rem;font-size:.76rem}
.agent-tools-box summary{cursor:pointer;color:#cbd5e1;font-weight:600;display:flex;align-items:center;justify-content:space-between;gap:.5rem}
.agent-tools-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(220px,1fr));gap:.35rem .75rem;margin-top:.5rem}
.agent-tool-opt{display:flex;align-items:flex-start;gap:.4rem;color:#cbd5e1;margin:0;cursor:pointer;font-size:.75rem}
.agent-tool-opt input{width:auto;margin:.15rem 0 0}
</style>
</head>
<body>
<header>
  <div class="brand">
    <h1>Splunk Evidence Investigator</h1>
    <p>Autonomous SOC Triage</p>
  </div>
  <nav class="tabs" aria-label="Workspace mode">
    <button class="tab active" id="evidenceTab" type="button">Ad hoc evidence</button>
    <button class="tab" id="notableTab" type="button">Incident Review</button>
    <button class="tab" id="cveTab" type="button">CVE Hunt</button>
    <button class="tab" id="historyTab" type="button">Recent runs</button>
    <button class="tab" id="redactTab" type="button">Redact Text</button>
    <button class="tab" id="agentChatTab" type="button">Agent Chat</button>
    <button class="tab" id="activeAgentsTab" type="button">Active Agents</button>
  </nav>
  <div class="badges" id="envBadges">
    <label class="env-switch">
      <span>Target</span>
      <select id="envSelect" title="Switch between Splunk environments without restarting"></select>
    </label>
    <span class="badge running-jump" id="activeConsoleChip" role="button" tabindex="0" hidden>Running</span>
    <span class="badge ok" id="autoTriageHeaderPill" hidden>Auto-Triage ON</span>
    <span class="badge" id="badgeRuntime">Checking…</span>
  </div>
</header>

<details class="banner-warn" id="envNotice"></details>

<main>
  <section class="card">
    <details class="model-strip" id="modelConfigStrip">
      <summary>
        <span>Model Settings</span>
        <span id="modelConfigSummary" style="color:#7dd3fc;font-weight:600">Loading…</span>
      </summary>
      <label for="modelSelect" style="margin-top:0">Reasoning model</label>
      <select id="modelSelect" title="Configured reasoning model"></select>
      <div class="row" style="margin-top:.4rem">
        <div>
          <label for="thinkingEffort" style="margin-top:0">Thinking effort</label>
          <select id="thinkingEffort" title="Reasoning effort passed to supported gateways (auto-falls back if unsupported)">
            <option value="default">Gateway default</option>
            <option value="low">Low (fast)</option>
            <option value="medium" selected>Medium</option>
            <option value="high">High (deep)</option>
          </select>
        </div>
        <div>
          <label for="conclusionModelSelect" style="margin-top:0">Conclusion model</label>
          <select id="conclusionModelSelect" title="Optional deeper model for final synthesis only">
            <option value="" selected>Same as reasoning</option>
          </select>
        </div>
      </div>
    </details>

    <div id="evidencePanel">
      <form id="submission">
        <label for="evidence">Paste log or event text</label>
        <textarea id="evidence" placeholder="Paste multi-line JSON, JSONL, CSV, Sysmon, or raw log evidence"></textarea>
        <label for="file">Or load UTF-8 file (.json, .jsonl, .csv, .txt, .log — max 1 MB)</label>
        <input id="file" type="file" accept=".json,.jsonl,.csv,.txt,.log">
        <div class="row">
          <div><label for="earliest">Earliest</label><input id="earliest" type="text" value="-1h" required></div>
          <div><label for="latest">Latest</label><input id="latest" type="text" value="now" required></div>
        </div>
        <div class="row">
          <div><label for="host">Optional host</label><input id="host" type="text" placeholder="WKS-TEST-0120"></div>
          <div><label for="user">Optional user</label><input id="user" type="text" placeholder="TEST\analyst"></div>
        </div>
        <label class="check"><input id="retainLocal" type="checkbox"><span>Retain unredacted local copy in temp staging only (Gateway, PostgreSQL, and report always get redacted text)</span></label>
        <div class="btn-row">
          <button type="submit">Stage for review</button>
          <button type="button" class="secondary" id="stageAndRunBtn">Stage &amp; Run Live</button>
        </div>
      </form>
    </div>

    <div id="notablePanel" hidden>
      <p class="muted" style="margin-top:0" id="notableHint">Load recent Incident Review notables from the selected Splunk environment (cached 30s).</p>
      <div class="row" style="margin-bottom:.5rem">
        <div>
          <label for="notableStatus" style="margin-top:0">Notable status</label>
          <select id="notableStatus">
            <option value="open" selected>Open (New / In Progress)</option>
            <option value="closed">Closed / Resolved</option>
            <option value="all">All (Open + Closed)</option>
          </select>
        </div>
        <div style="display:flex;align-items:flex-end;gap:.4rem">
          <button id="loadNotables" type="button">Load</button>
          <button id="refreshNotables" type="button" class="secondary">Refresh</button>
        </div>
      </div>
      <div class="btn-row" style="margin-top:.2rem;margin-bottom:.6rem">
        <button id="stageNotable" type="button" disabled>Stage notable for review</button>
        <button id="runNotable" type="button" class="success" disabled>Stage &amp; Run Live</button>
      </div>
      <details class="auto-triage-box">
        <summary style="cursor:pointer;font-size:.78rem;color:#cbd5e1;font-weight:600;list-style:none;display:flex;justify-content:space-between;align-items:center">
          <span>Auto-triage New notables</span>
          <span class="muted" id="autoTriageStatusText" style="font-size:.73rem;font-weight:400">Off</span>
        </summary>
        <div style="margin-top:.45rem">
          <label class="check" style="margin:0;color:#e2e8f0;font-weight:600">
            <input id="autoTriageToggle" type="checkbox">
            <span>Enable auto-triage polling</span>
          </label>
          <div class="auto-triage-grid">
            <div>
              <label for="autoTriageInterval">Poll</label>
              <select id="autoTriageInterval">
                <option value="300" selected>5 min</option>
                <option value="600">10 min</option>
                <option value="900">15 min</option>
              </select>
            </div>
            <div>
              <label for="autoTriageUrgency">Min urgency</label>
              <select id="autoTriageUrgency">
                <option value="medium" selected>Medium+</option>
                <option value="all">All</option>
                <option value="high">High+</option>
              </select>
            </div>
            <div>
              <label for="autoTriageMaxHr">Max/hr</label>
              <input id="autoTriageMaxHr" type="text" value="10">
            </div>
          </div>
        </div>
      </details>
      <label for="notableFamily">Alert family</label>
      <select id="notableFamily"><option value="">All alert families</option></select>
      <label>Select notable</label>
      <input type="hidden" id="notables" value="">
      <div class="notable-list" id="notablesList"><span class="muted">— click Load —</span></div>
      <div id="notableContractBadge" class="muted" style="margin:.4rem 0"></div>
      <pre class="box" id="notableDetails">No notable selected.</pre>
      <div class="assign-box" id="notableAssignBox" hidden>
        <div style="display:flex;justify-content:space-between;align-items:center;gap:.5rem">
          <strong style="font-size:.82rem;color:#93c5fd">Assign Notable</strong>
          <span class="muted" id="notableCurrentOwner" style="font-size:.74rem"></span>
        </div>
        <div class="assign-row">
          <div>
            <label for="assignOwnerInput" style="font-size:.73rem;margin:0">New owner</label>
            <input id="assignOwnerInput" type="text" list="splunkOwnersList" placeholder="Filter or type username (e.g. justin swinney)">
          </div>
          <div style="max-width:130px">
            <label for="assignStatusSelect" style="font-size:.73rem;margin:0">Status (opt)</label>
            <select id="assignStatusSelect">
              <option value="">Keep current</option>
              <option value="2">In Progress</option>
              <option value="3">Pending</option>
              <option value="4">Resolved</option>
              <option value="5">Closed</option>
            </select>
          </div>
          <div style="flex:1.5;min-width:150px">
            <label for="assignCommentInput" style="font-size:.73rem;margin:0">Comment (opt)</label>
            <input id="assignCommentInput" type="text" placeholder="Assignment note...">
          </div>
          <button type="button" class="xs" id="assignNotableBtn" style="margin-bottom:2px">Assign</button>
        </div>
        <div class="status-msg" id="assignNotableStatus"></div>
      </div>
      <div class="btn-row" id="notableRuleActionRow" hidden style="margin-top:.4rem">
        <button type="button" class="xs" id="openEditNotableFromTabBtn">Edit / Close Event…</button>
        <button type="button" class="secondary xs" id="openRuleFromNotableBtn">Inspect / Tune Rule SPL…</button>
      </div>
      <details id="sopPreviewWrap" hidden>
        <summary>Matching Advisory SOP preview</summary>
        <pre class="box" id="sopPreview"></pre>
      </details>
    </div>

    <div id="cvePanel" hidden>
      <p class="muted" style="margin-top:0;font-size:.8rem">Proactive Day-0 hunt from cached CISA KEV + NVD API 2.0 feeds. Runs Q1/Q2/Q3 in parallel (read-only) and redacts hosts/IPs before any LLM report call.</p>
      <div class="btn-row" style="margin-top:0;align-items:center;flex-wrap:wrap">
        <button id="cvePriorityTabBtn" type="button" class="xs">Priority (KEV)</button>
        <button id="cveEmergingTabBtn" type="button" class="secondary xs">All Emerging (NVD)</button>
        <button id="cveRefreshBtn" type="button" class="secondary xs">Refresh Feed</button>
        <button id="cveManualBtn" type="button" class="secondary xs">Manual CVE...</button>
      </div>
      <div class="cve-search-row">
        <input id="cveSearchInput" type="text" placeholder="Search CVE number (e.g. 125632 or 2026-125632) or product keyword...">
        <button id="cveSearchClear" type="button" class="secondary xs">Clear</button>
      </div>
      <div class="muted" id="cveFeedStatus" style="font-size:.73rem;margin-top:.35rem">Click a tab or Refresh Feed to load CVEs.</div>
      <details id="cveListAccordion" class="cve-accordion" open>
        <summary id="cveListAccordionLabel">CVE List (click to collapse / expand)</summary>
        <div class="cve-table-wrap" style="margin-top:.2rem">
          <table class="cve-table">
            <thead>
              <tr>
                <th data-sort="cve_id">CVE ID</th>
                <th data-sort="impact_summary">Impact Summary</th>
                <th data-sort="score">KEV / CVSS</th>
                <th data-sort="published">Published</th>
              </tr>
            </thead>
            <tbody id="cveTableBody">
              <tr><td colspan="4" class="muted">No CVEs loaded yet.</td></tr>
            </tbody>
          </table>
        </div>
      </details>
      <div id="cveResultArea"></div>
    </div>

    <div id="cveModalBackdrop" class="cve-modal-backdrop" hidden>
      <div class="cve-modal">
        <h3 id="cveModalTitle">Confirm CVE Hunt Parameters</h3>
        <p class="muted" id="cveModalSummary" style="margin:0 0 .65rem;font-size:.79rem"></p>
        <div id="cveModalOsWarn" class="muted" hidden style="padding:.45rem .6rem;border:1px solid #d97706;border-radius:6px;background:rgba(120,53,15,.22);color:#fde68a;font-size:.77rem;margin-bottom:.6rem">
          OS / Kernel CVE detected — Q2 software inventory pivot (plugin 20811/22869) will be skipped automatically to avoid matching every host.
        </div>
        <label for="cveModalId">CVE ID</label>
        <input id="cveModalId" type="text" placeholder="CVE-2026-12345">
        <label for="cveModalKeyword">Product keyword (required for Q2 pivot)</label>
        <input id="cveModalKeyword" type="text" placeholder="e.g. tomcat, openssl, nodejs">
        <div class="row">
          <div>
            <label for="cveModalVersion">Affected version range (optional)</label>
            <input id="cveModalVersion" type="text" placeholder="e.g. < 9.0.125">
          </div>
          <div>
            <label for="cveModalDays">Lookback days (Q1/Q2)</label>
            <input id="cveModalDays" type="number" min="1" max="30" value="7">
          </div>
        </div>
        <label for="cveModalUri">Optional exploit URI / indicator pattern (Q3, last 72h)</label>
        <input id="cveModalUri" type="text" placeholder="e.g. /manager/html (leave blank for CVE ID only)">
        <div id="cveModalError" hidden style="margin-top:.55rem;padding:.45rem .6rem;border:1px solid #e11d48;border-radius:6px;background:rgba(136,19,55,.25);color:#fecdd3;font-size:.79rem"></div>
        <div class="btn-row" style="margin-top:.85rem;justify-content:flex-end">
          <button id="cveModalCancel" type="button" class="secondary">Cancel</button>
          <button id="cveModalRun" type="button">Run Investigation</button>
        </div>
      </div>
    </div>

    <div id="historyPanel" hidden>
      <div class="btn-row" style="margin-top:0;margin-bottom:.45rem;align-items:center">
        <button id="refreshHistory" type="button" class="secondary xs">Refresh list</button>
        <select id="historyWorkflowFilter" style="width:auto;padding:.25rem .45rem;font-size:.78rem">
          <option value="all" selected>All workflows</option>
          <option value="Incident Review">Incident Review</option>
          <option value="CVE Hunting">CVE Hunting</option>
          <option value="Threat Hunting">Threat Hunting</option>
          <option value="Ad hoc evidence">Ad hoc evidence</option>
        </select>
        <select id="historyFilter" style="width:auto;padding:.25rem .45rem;font-size:.78rem">
          <option value="all" selected>All runs</option>
          <option value="auto">Auto-triaged</option>
          <option value="manual">Manual</option>
        </select>
        <select id="historyArchiveFilter" style="width:auto;padding:.25rem .45rem;font-size:.78rem">
          <option value="active" selected>Active</option>
          <option value="archived">Archived</option>
          <option value="all">All</option>
        </select>
        <select id="historyTuningFilter" style="width:auto;padding:.25rem .45rem;font-size:.78rem">
          <option value="all" selected>All tuning</option>
          <option value="needs_tuning">Needs tuning</option>
          <option value="no_tuning">No tuning</option>
        </select>
        <select id="historyStatusFilter" style="width:auto;padding:.25rem .45rem;font-size:.78rem">
          <option value="all" selected>All status</option>
          <option value="completed">Completed</option>
          <option value="failed">Failed / Cancelled</option>
          <option value="running">Running</option>
          <option value="review">Review</option>
        </select>
      </div>
      <select id="historyFamilyFilter" style="margin-bottom:.45rem;padding:.3rem .45rem;font-size:.78rem">
        <option value="">All alert types</option>
      </select>
      <div class="btn-row" style="margin-top:0;margin-bottom:.55rem;align-items:center">
        <label class="check" style="margin:0;font-size:.78rem;color:#cbd5e1">
          <input id="historySelectAll" type="checkbox">
          <span>Select all</span>
        </label>
        <button id="batchArchiveBtn" type="button" class="secondary xs" disabled>Archive</button>
        <button id="batchUnarchiveBtn" type="button" class="secondary xs" disabled>Unarchive</button>
        <button id="batchDeleteBtn" type="button" class="danger xs" disabled>Delete selected</button>
      </div>
      <div class="history-list" id="historyList"><span class="muted">No saved investigations yet.</span></div>
    </div>

    <div id="redactPanel" hidden>
      <label for="redactInput" style="margin-top:0">Paste raw logs, JSON, or audit output</label>
      <textarea id="redactInput" rows="7" placeholder="Paste Splunk logs, JSON, or terminal text here to redact usernames, hostnames, IPs, emails, EDIPIs, and secrets locally..."></textarea>
      <div class="btn-row">
        <button id="redactBtn" type="button">Redact Text</button>
        <button id="redactCopyBtn" type="button" class="secondary" disabled>Copy Redacted</button>
        <button id="redactClearBtn" type="button" class="secondary">Clear</button>
      </div>
      <div id="redactStatus" class="muted" style="margin-top:.5rem;font-size:.8rem"></div>
      <label for="redactOutput">Redacted output (safe to share)</label>
      <textarea id="redactOutput" rows="7" readonly placeholder="Redacted text will appear here..."></textarea>
    </div>

    <div id="agentChatPanel" hidden>
      <div class="btn-row" style="margin-top:0;margin-bottom:.6rem;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:.5rem">
        <div style="display:flex;gap:.4rem;align-items:center;flex-wrap:wrap">
          <select id="agentThreadSelect" style="min-width:190px;max-width:300px;margin:0"></select>
          <button id="agentNewThreadBtn" type="button" class="secondary xs" style="white-space:nowrap">New Chat</button>
          <button id="agentArchiveThreadBtn" type="button" class="secondary xs" style="white-space:nowrap" title="Archive or restore current chat">Archive</button>
          <button id="agentDeleteThreadBtn" type="button" class="danger xs" style="white-space:nowrap" title="Delete current chat">Delete</button>
          <label style="margin:0;display:flex;align-items:center;gap:.25rem;color:#94a3b8;font-size:.73rem;white-space:nowrap;cursor:pointer">
            <input type="checkbox" id="agentShowArchived" style="width:auto;margin:0"> Archived
          </label>
        </div>
        <div style="display:flex;gap:.45rem;align-items:center;flex-wrap:wrap;font-size:.75rem">
          <label style="margin:0;display:flex;align-items:center;gap:.3rem;color:#94a3b8;white-space:nowrap">Chat
            <select id="agentChatModelSelect" style="min-width:140px;margin:0;padding:.2rem .4rem;font-size:.75rem"></select>
          </label>
          <label style="margin:0;display:flex;align-items:center;gap:.3rem;color:#94a3b8;white-space:nowrap">Sub-task
            <select id="agentWorkerModelSelect" style="min-width:140px;margin:0;padding:.2rem .4rem;font-size:.75rem"></select>
          </label>
          <label style="margin:0;display:flex;align-items:center;gap:.3rem;color:#94a3b8;white-space:nowrap">Tools
            <select id="agentToolsModeSelect" style="margin:0;padding:.2rem .4rem;font-size:.75rem">
              <option value="auto" selected>Auto (when needed)</option>
              <option value="on">Always On</option>
              <option value="off">Off (chat only)</option>
            </select>
          </label>
        </div>
      </div>
      <details class="agent-tools-box" id="agentToolsDrawer">
        <summary>
          <span id="agentToolsSummary">Available Tools</span>
          <span class="muted" style="font-weight:400;font-size:.72rem">Only enabled tools are included in the system prompt</span>
        </summary>
        <div class="btn-row" style="margin:.45rem 0 .2rem;gap:.35rem">
          <button type="button" class="secondary xs" id="agentToolsAllBtn">Enable All</button>
          <button type="button" class="secondary xs" id="agentToolsReadOnlyBtn">Read-Only Only</button>
          <button type="button" class="secondary xs" id="agentToolsNoneBtn">Disable All</button>
        </div>
        <div class="agent-tools-grid" id="agentToolsGrid"></div>
      </details>
      <div class="token-bar" id="agentTokenBar" hidden>
        <span id="agentTokenText">API tokens: —</span>
        <span id="agentContextText">Context: —</span>
      </div>
      <div class="agent-chat-log" id="agentChatLog">
        <div class="muted">Ask the SOC Orchestrator to list notables, run bounded SPL, draft rule tunes, spawn investigations, or queue approval-gated Splunk updates.</div>
      </div>
      <div style="display:flex;gap:.5rem;margin-top:.65rem;align-items:flex-end">
        <textarea id="agentChatInput" rows="2" placeholder="Ask the SOC Agent... (Enter to send, Shift+Enter for newline)" style="flex:1;margin:0"></textarea>
        <button id="agentChatSendBtn" type="button" style="height:2.5rem">Send</button>
      </div>
      <div id="agentChatStatus" class="status-msg"></div>
    </div>

    <div id="activeAgentsPanel" hidden>
      <div class="btn-row" style="margin-top:0;margin-bottom:.6rem;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:.5rem">
        <div style="display:flex;gap:.35rem;align-items:center;flex-wrap:wrap" id="agentTaskFilters">
          <button type="button" class="xs active" data-filter="all">All</button>
          <button type="button" class="xs secondary" data-filter="running">Running</button>
          <button type="button" class="xs secondary" data-filter="pending_approval">Approvals</button>
          <button type="button" class="xs secondary" data-filter="completed">Completed</button>
          <button type="button" class="xs secondary" data-filter="failed">Failed</button>
        </div>
        <div style="display:flex;gap:.4rem;align-items:center">
          <button id="agentTasksClearBtn" type="button" class="secondary xs">Clear Finished</button>
          <button id="agentTasksRefreshBtn" type="button" class="secondary xs">Refresh</button>
        </div>
      </div>
      <div id="agentTasksList"><span class="muted">No spawned agent tasks yet.</span></div>
    </div>

    <div class="review-box" id="reviewBox" hidden>
      <h3 style="margin-top:0">2. Analyst Review Gate</h3>
      <p class="muted" id="reviewSummary" style="margin:.25rem 0 .5rem">Inspect staged parameters before launching the read-only runner.</p>
      <pre class="box" id="details" style="max-height:9rem"></pre>
      <div class="btn-row">
        <button id="confirmStartBtn" type="button" class="success">Start read-only investigation</button>
        <button id="discardReviewBtn" type="button" class="secondary">Close preview</button>
      </div>
    </div>
  </section>

  <section class="card" id="investigationConsoleCard">
    <h2>
      <span>Investigation Console</span>
      <span style="display:flex;gap:.4rem;align-items:center">
        <span class="pill review" id="statePill">IDLE</span>
        <span class="muted" id="elapsedEl" style="font-family:Consolas,monospace">00:00</span>
        <button id="cancelBtn" type="button" class="danger xs" hidden>Stop / Cancel</button>
      </span>
    </h2>

    <div class="progress-wrap">
      <div class="progress-meta">
        <span id="stage">Ready — stage an investigation on the left.</span>
        <span id="streamMode" class="muted">Idle</span>
      </div>
      <div class="progress"><div id="bar" style="width:0%"></div></div>
    </div>
    <div class="token-bar" id="tokenUsageBar" hidden>
      <span id="tokenUsageText">API tokens: —</span>
      <span id="contextWindowText">Context: —</span>
    </div>

    <div class="ws-tabs">
      <div class="ws-tab-group">
        <button type="button" class="ws-tab active" id="wsTabConsole">Live Console</button>
        <button type="button" class="ws-tab" id="wsTabAssessment">Assessment &amp; Actions<span class="ws-dot" id="wsAssessmentDot" hidden></span></button>
        <button type="button" class="ws-tab" id="wsTabRule">Rule Editor (SPL)</button>
      </div>
      <span class="muted" id="reportPathText" style="font-size:.73rem"></span>
    </div>

    <div id="wsPaneConsole">
      <div class="term-shell" style="margin-top:0">
        <div class="term-bar">
          <div class="term-title">
            <span class="dot" id="liveDot"></span>
            <span>autonomous_investigator.py --live</span>
          </div>
          <div class="term-controls">
            <input type="text" id="termFilter" placeholder="Filter lines…">
            <button type="button" class="secondary xs" id="copyLogBtn">Copy</button>
            <button type="button" class="secondary xs" id="downloadLogBtn">Save .log</button>
          </div>
        </div>
        <div class="terminal" id="activity"><div class="term-empty">Ready. Paste evidence or select a notable on the left, then click Stage &amp; Run Live.</div></div>
      </div>
    </div>

    <div id="wsPaneAssessment" hidden>
      <div class="action-toolbar">
        <button type="button" class="xs" id="openEditNotableBtn" hidden style="background:#2563eb;border-color:#3b82f6">Edit / Close Notable…</button>
        <button type="button" class="secondary xs" id="copyClosureBtn">Copy closure note</button>
        <button type="button" class="secondary xs" id="jumpToRuleEditorBtn">Tune Rule SPL…</button>
        <span class="spacer"></span>
      </div>
      <div class="assessment-card" id="assessmentCard">
        <h3 style="margin-top:0;color:#6ee7b7">Evidence-Backed Assessment</h3>
        <div class="assessment-grid" id="assessmentGrid"><div class="muted" style="padding:.25rem 0">Run an investigation or select a completed run in Recent runs to view the verdict, closure note, and tuning recommendation here.</div></div>
        <label>Verdict summary</label>
        <pre class="box" id="verdictSummary" style="max-height:8rem">—</pre>
        <label>Closure note</label>
        <pre class="box" id="closureNote" style="max-height:11rem">—</pre>
        <label>Tuning recommendation</label>
        <pre class="box" id="tuningRec" style="max-height:10rem">—</pre>
        <div class="compare-card" id="closureComparisonCard" hidden>
          <div class="compare-head">
            <h3 style="margin:0;color:#93c5fd">Prior Analyst Closure vs. Investigator</h3>
            <span class="pill compare" id="compareMatchPill">COMPARE</span>
          </div>
          <div class="compare-grid">
            <div class="compare-col">
              <h4>Prior Analyst Closure (Splunk ES)</h4>
              <div class="muted" id="priorClosureMeta" style="margin-bottom:.4rem"></div>
              <pre class="box" id="priorClosureComment" style="max-height:10rem;margin:0"></pre>
            </div>
            <div class="compare-col">
              <h4>Autonomous Investigator</h4>
              <div class="muted" id="aiClosureMeta" style="margin-bottom:.4rem"></div>
              <pre class="box" id="aiClosureNote" style="max-height:10rem;margin:0"></pre>
            </div>
          </div>
        </div>
      </div>
    </div>

    <div id="wsPaneRule" hidden>
      <details class="rule-editor-card" id="ruleEditorCard" open style="margin-top:0">
        <summary>
          <span>Rule Search &amp; Drilldown Editor</span>
          <span class="muted" id="ruleEditorMeta" style="font-size:.75rem;font-weight:400">Load a rule to compare &amp; tune</span>
        </summary>
        <div style="margin-top:.65rem">
          <div class="btn-row" style="margin-top:0;align-items:center;flex-wrap:wrap">
            <input id="ruleNameInput" type="text" placeholder="Correlation search name (exact title)" style="flex:1;min-width:220px;margin:0">
            <button type="button" class="xs" id="loadRuleBtn">Load Rule</button>
            <button type="button" class="xs" id="suggestTuneBtn" disabled style="background:#7c3aed;border-color:#8b5cf6">Suggest Tune</button>
            <button type="button" class="secondary xs" id="formatRuleSplBtn">Format SPL</button>
            <button type="button" class="secondary xs" id="expandRuleModalBtn">Expand View</button>
            <button type="button" class="secondary xs" id="previewRuleDiffBtn" disabled>Preview Diff</button>
          </div>
          <div class="muted" id="ruleEditorPath" style="font-size:.74rem;margin:.35rem 0"></div>
          <div class="tune-banner" id="tuneBanner" hidden>
            <span class="tune-pill none" id="tuneTargetPill">NO TUNING SUGGESTED</span>
            <span id="tuneRationaleText" style="color:#e2e8f0"></span>
          </div>
          <div class="spl-split-head" style="margin-top:.55rem">
            <span>Correlation Search SPL</span>
            <span class="muted" style="font-weight:400;text-transform:none">Left: Original (Live) · Right: Suggested / Proposed Edit</span>
          </div>
          <div class="spl-split-grid">
            <div class="spl-split-col">
              <label for="ruleSearchOrig" style="margin:0;font-size:.73rem;color:#94a3b8">Original</label>
              <textarea id="ruleSearchOrig" class="rule-spl-area spl-area-ro spl-zoomable" readonly spellcheck="false" title="Click to expand in centered view" placeholder="Load a rule to view original correlation SPL..."></textarea>
            </div>
            <div class="spl-split-col">
              <div style="display:flex;justify-content:space-between;align-items:center">
                <label for="ruleSearchEdit" style="margin:0;font-size:.73rem;color:#7dd3fc">Suggested / Proposed</label>
                <button type="button" class="secondary xs" id="copySearchFromOrigBtn" style="padding:.12rem .42rem;font-size:.68rem">Copy from Original</button>
              </div>
              <textarea id="ruleSearchEdit" class="rule-spl-area spl-zoomable" spellcheck="false" title="Click to expand in centered view" placeholder="No tuning suggested."></textarea>
            </div>
          </div>
          <div class="spl-split-head" style="margin-top:.7rem">
            <span>Drilldown Search SPL <span class="muted" id="ruleDrilldownModeLabel" style="font-weight:400"></span></span>
            <span class="muted" style="font-weight:400;text-transform:none">Left: Original (Live) · Right: Suggested / Proposed Edit</span>
          </div>
          <div class="spl-split-grid">
            <div class="spl-split-col">
              <label for="ruleDrilldownOrig" style="margin:0;font-size:.73rem;color:#94a3b8">Original</label>
              <textarea id="ruleDrilldownOrig" class="rule-spl-area spl-area-ro spl-zoomable" readonly spellcheck="false" title="Click to expand in centered view" placeholder="Load a rule to view original drilldown SPL..."></textarea>
            </div>
            <div class="spl-split-col">
              <div style="display:flex;justify-content:space-between;align-items:center">
                <label for="ruleDrilldownEdit" style="margin:0;font-size:.73rem;color:#7dd3fc">Suggested / Proposed</label>
                <button type="button" class="secondary xs" id="copyDdFromOrigBtn" style="padding:.12rem .42rem;font-size:.68rem">Copy from Original</button>
              </div>
              <textarea id="ruleDrilldownEdit" class="rule-spl-area spl-zoomable" spellcheck="false" title="Click to expand in centered view" placeholder="No tuning suggested."></textarea>
            </div>
          </div>
          <div id="ruleDiffContainer" hidden style="margin-top:.6rem">
            <strong style="font-size:.82rem;color:#e2e8f0">Proposed Changes Diff (Current vs. Proposed)</strong>
            <div id="ruleDiffBody"></div>
          </div>
          <div class="approval-bar" id="ruleApprovalBar" hidden>
            <label>
              <input type="checkbox" id="ruleApproveCheckbox">
              <span>I have reviewed the diff above and approve modifying this Splunk saved search.</span>
            </label>
            <button type="button" class="btn-approve xs" id="applyRuleUpdateBtn" disabled>Approve &amp; Apply to Splunk</button>
          </div>
          <div class="status-msg" id="ruleEditorStatus"></div>
        </div>
      </details>
    </div>

    <details id="redactedAuditDrawer" hidden style="margin-top:.75rem">
      <summary>Redacted Gemini Wire Audit (Exact Payload Sent to Model) <span class="pill match" id="redactedAuditPill" style="margin-left:.4rem">0 tokens masked</span></summary>
      <div class="muted" id="redactedAuditMeta" style="margin:.45rem 0"></div>
      <div class="btn-row" style="margin:.35rem 0">
        <button type="button" class="secondary xs" id="copyRedactedAuditBtn">Copy redacted audit JSON</button>
      </div>
      <pre class="box" id="redactedAuditContent" style="max-height:20rem"></pre>
    </details>

    <details>
      <summary>Structured job JSON</summary>
      <pre class="box" id="result">No active job.</pre>
    </details>
  </section>
</main>

<datalist id="splunkOwnersList"></datalist>
<div class="spl-modal-backdrop" id="editNotableModal" hidden>
  <div class="spl-modal" role="dialog" aria-modal="true" aria-labelledby="editNotableTitle" style="width:min(94vw,620px);height:auto;max-height:90vh">
    <div class="spl-modal-head">
      <strong id="editNotableTitle" style="color:#f8fafc;font-size:1.05rem">Edit Events</strong>
      <button type="button" class="secondary xs" id="editNotableCloseTopBtn">×</button>
    </div>
    <div class="spl-modal-body" style="gap:.65rem">
      <div class="muted" id="editNotableBanner" style="font-size:.82rem;padding:.45rem .65rem;background:#0f172a;border:1px solid #1e293b;border-radius:6px">1 event(s) selected.</div>
      <div style="display:grid;grid-template-columns:120px 1fr;gap:.65rem .85rem;align-items:center">
        <label for="editNotableStatus" style="margin:0;color:#cbd5e1;font-size:.86rem">Status</label>
        <select id="editNotableStatus" style="margin:0">
          <option value="1">New</option>
          <option value="2">In Progress</option>
          <option value="3">Pending</option>
          <option value="4">Resolved</option>
          <option value="5">Closed</option>
        </select>
        <label for="editNotableUrgency" style="margin:0;color:#cbd5e1;font-size:.86rem">Urgency</label>
        <select id="editNotableUrgency" style="margin:0">
          <option value="informational">Informational</option>
          <option value="low">Low</option>
          <option value="medium">Medium</option>
          <option value="high">High</option>
          <option value="critical">Critical</option>
        </select>
        <label for="editNotableOwner" style="margin:0;color:#cbd5e1;font-size:.86rem">Owner</label>
        <div>
          <input id="editNotableOwner" type="text" list="splunkOwnersList" placeholder="Filter or type username (e.g. justin swinney)" style="margin:0">
          <button type="button" id="editNotableAssignMeBtn" style="background:none;border:none;color:#38bdf8;padding:.2rem 0 0;font-size:.78rem;cursor:pointer;text-decoration:none">Assign to me</button>
        </div>
        <label for="editNotableDisposition" style="margin:0;color:#cbd5e1;font-size:.86rem">Disposition</label>
        <select id="editNotableDisposition" style="margin:0">
          <option value="disposition:6">Undetermined</option>
          <option value="disposition:1">True Positive - Suspicious Activity</option>
          <option value="disposition:2">Benign Positive - Suspicious But Expected</option>
          <option value="disposition:3">False Positive - Incorrect Analytic Logic</option>
          <option value="disposition:4">False Positive - Inaccurate Data</option>
          <option value="disposition:5">Other</option>
        </select>
        <label for="editNotableComment" style="margin:0;align-self:start;padding-top:.4rem;color:#cbd5e1;font-size:.86rem">Comment</label>
        <div>
          <textarea id="editNotableComment" class="rule-spl-area" rows="5" placeholder="Enter closure notes or modify the generated note..." style="white-space:pre-wrap;min-height:7.5rem;font-family:inherit;font-size:.82rem"></textarea>
          <div class="btn-row" style="margin-top:.3rem;gap:.4rem">
            <button type="button" class="secondary xs" id="editNotableUseGeneratedBtn">Use Generated Closure Note</button>
            <button type="button" class="secondary xs" id="editNotableClearCommentBtn">Clear</button>
          </div>
        </div>
      </div>
      <div class="status-msg" id="editNotableSaveStatus"></div>
    </div>
    <div class="spl-modal-foot" style="justify-content:flex-end;gap:.55rem">
      <button type="button" class="secondary xs" id="editNotableCloseBtn">Close</button>
      <button type="button" class="xs" id="editNotableSaveBtn" style="background:#2563eb;border-color:#3b82f6;color:#fff;font-weight:600;padding:.45rem 1rem">Save Changes</button>
    </div>
  </div>
</div>
<div class="spl-modal-backdrop" id="splZoomModal" hidden>
  <div class="spl-modal" role="dialog" aria-modal="true" aria-labelledby="splZoomTitle" style="width:min(92vw,1180px);height:82vh">
    <div class="spl-modal-head">
      <div>
        <strong id="splZoomTitle" style="color:#f1f5f9;font-size:.98rem">SPL View</strong>
        <div class="muted" id="splZoomSubtitle" style="font-size:.75rem"></div>
      </div>
      <div class="btn-row" style="margin:0">
        <button type="button" class="secondary xs" id="splZoomFormatBtn">Format SPL</button>
        <button type="button" class="xs" id="splZoomCopyBtn">Copy SPL</button>
        <button type="button" class="secondary xs" id="splZoomCloseBtn">Close (Esc)</button>
      </div>
    </div>
    <div class="spl-modal-body" style="padding:.85rem 1rem">
      <textarea id="splZoomArea" class="rule-spl-area" spellcheck="false" style="flex:1;height:100%;max-height:none;min-height:18rem;font-size:.84rem;line-height:1.58"></textarea>
    </div>
    <div class="spl-modal-foot" style="justify-content:space-between">
      <span class="muted" id="splZoomModeNote" style="font-size:.76rem"></span>
      <button type="button" class="secondary xs" id="splZoomDoneBtn">Done</button>
    </div>
  </div>
</div>
<div class="spl-modal-backdrop" id="splExpandModal" hidden>
  <div class="spl-modal" role="dialog" aria-modal="true" aria-labelledby="splModalTitle">
    <div class="spl-modal-head">
      <div>
        <strong id="splModalTitle" style="color:#e2e8f0;font-size:.95rem">Expanded Rule SPL Editor</strong>
        <div class="muted" id="splModalMeta" style="font-size:.75rem"></div>
      </div>
      <div class="btn-row" style="margin:0">
        <button type="button" class="secondary xs" id="splModalFormatBtn">Format SPL</button>
        <button type="button" class="secondary xs" id="splModalDiffBtn">Preview Diff</button>
        <button type="button" class="secondary xs" id="splModalCloseBtn">Close (Esc)</button>
      </div>
    </div>
    <div class="spl-modal-body">
      <div class="spl-modal-grid">
        <div class="spl-modal-col">
          <label for="splModalSearchEdit" style="margin:0">Correlation Search SPL (<code>search</code>)</label>
          <textarea id="splModalSearchEdit" class="rule-spl-area" spellcheck="false"></textarea>
        </div>
        <div class="spl-modal-col">
          <label for="splModalDrilldownEdit" style="margin:0">Drilldown Search SPL <span class="muted" id="splModalDdMode" style="font-weight:400"></span></label>
          <textarea id="splModalDrilldownEdit" class="rule-spl-area" spellcheck="false"></textarea>
        </div>
      </div>
      <div id="splModalDiffContainer" hidden>
        <strong style="font-size:.82rem;color:#e2e8f0">Unified Diff (Current Splunk Value vs. Proposed)</strong>
        <div id="splModalDiffBody"></div>
      </div>
    </div>
    <div class="spl-modal-foot">
      <label style="margin:0;display:flex;align-items:center;gap:.45rem;color:#fcd34d;font-size:.82rem;font-weight:600;cursor:pointer">
        <input type="checkbox" id="splModalApproveCheckbox">
        <span>I have reviewed the diff and approve modifying this Splunk saved search.</span>
      </label>
      <div style="display:flex;align-items:center;gap:.6rem">
        <span class="status-msg" id="splModalStatus" style="margin:0"></span>
        <button type="button" class="btn-approve xs" id="splModalApplyBtn" disabled>Approve &amp; Apply to Splunk</button>
      </div>
    </div>
  </div>
</div>

<script>
const byId = id => document.getElementById(id);
let jobId = null;
let rows = [];
let eventSource = null;
let pollTimer = null;
let elapsedTimer = null;
let runStartedMs = null;
let showTimestamps = true;
let autoFollow = true;
let renderedSeq = 0;
let allEvents = [];
let currentJobState = 'idle';

const activityEl = byId('activity');
const barEl = byId('bar');
const stageEl = byId('stage');
const statePill = byId('statePill');
const liveDot = byId('liveDot');
const streamMode = byId('streamMode');
const cancelBtn = byId('cancelBtn');
const resultEl = byId('result');
const elapsedEl = byId('elapsedEl');
const tokenUsageBar = byId('tokenUsageBar');
const tokenUsageText = byId('tokenUsageText');
const contextWindowText = byId('contextWindowText');

let currentTopTab = 'evidence';
let consoleOriginTab = 'evidence';
let lastJobState = '';
const TAB_LABELS = {
  evidence: 'Ad hoc evidence',
  notable: 'Incident Review',
  cve: 'CVE Hunt',
  history: 'Recent runs',
  redact: 'Redact Text',
  agentChat: 'Agent Chat',
  activeAgents: 'Active Agents',
};
let agentTasksTimer = null;
function syncConsoleVisibility() {
  const card = byId('investigationConsoleCard');
  const mainEl = document.querySelector('main');
  const chip = byId('activeConsoleChip');
  const showConsole = (currentTopTab === consoleOriginTab);
  if (card) card.hidden = !showConsole;
  if (mainEl) {
    mainEl.classList.toggle('cve-wide', currentTopTab === 'cve');
    mainEl.classList.toggle('console-hidden', !showConsole && currentTopTab !== 'cve');
  }
  if (chip) {
    const activeElsewhere = !showConsole && Boolean(jobId) && lastJobState === 'running';
    chip.hidden = !activeElsewhere;
    if (activeElsewhere) {
      chip.textContent = '● Running in ' + (TAB_LABELS[consoleOriginTab] || consoleOriginTab);
    }
  }
}
function setActiveTab(tab) {
  currentTopTab = tab;
  ['evidence', 'notable', 'cve', 'history', 'redact', 'agentChat', 'activeAgents'].forEach(name => {
    byId(name + 'Tab').classList.toggle('active', name === tab);
    byId(name + 'Panel').hidden = name !== tab;
  });
  syncConsoleVisibility();
  const mStrip = byId('modelConfigStrip');
  if (mStrip) mStrip.hidden = !(tab === 'evidence' || tab === 'notable');
  if (tab === 'history') loadHistory();
  if (tab === 'cve' && !cveLoadedOnce) loadCveFeed('priority', false);
  if (tab === 'agentChat') loadAgentThreads();
  if (tab === 'activeAgents') {
    loadAgentTasks();
    if (!agentTasksTimer) agentTasksTimer = setInterval(() => { if (currentTopTab === 'activeAgents') loadAgentTasks(); }, 3000);
  } else if (agentTasksTimer) {
    clearInterval(agentTasksTimer);
    agentTasksTimer = null;
  }
}
byId('activeConsoleChip').onclick = () => setActiveTab(consoleOriginTab);
byId('activeConsoleChip').onkeydown = ev => {
  if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); setActiveTab(consoleOriginTab); }
};
byId('evidenceTab').onclick = () => setActiveTab('evidence');
byId('notableTab').onclick = () => setActiveTab('notable');
byId('cveTab').onclick = () => setActiveTab('cve');
byId('historyTab').onclick = () => setActiveTab('history');
byId('redactTab').onclick = () => setActiveTab('redact');
byId('agentChatTab').onclick = () => setActiveTab('agentChat');
byId('activeAgentsTab').onclick = () => setActiveTab('activeAgents');

let cveCurrentTab = 'priority';
let cveLoadedOnce = false;
let cveRowsCache = [];
let cveSortKey = 'published';
let cveSortAsc = false;
let cveModalIsOs = false;
let cveFilterQuery = '';

function escHtml(val) {
  return String(val == null ? '' : val)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function renderCveTable() {
  const tbody = byId('cveTableBody');
  const q = (cveFilterQuery || '').trim().toLowerCase();
  const filtered = q
    ? cveRowsCache.filter(r => {
        const hay = [r.cve_id, r.impact_summary, r.vendor, r.product, r.suggested_keyword]
          .map(x => String(x || '').toLowerCase()).join(' ');
        return hay.includes(q);
      })
    : cveRowsCache;
  if (!filtered.length) {
    const rawQ = (cveFilterQuery || '').trim().toUpperCase();
    const curYear = String(new Date().getUTCFullYear());
    const normCve = /^\d{4}-\d{4,}$/.test(rawQ)
      ? ('CVE-' + rawQ)
      : (/^CVE-\d{4}-\d{4,}$/.test(rawQ)
        ? rawQ
        : (/^\d{4,}$/.test(rawQ) ? ('CVE-' + curYear + '-' + rawQ) : ''));
    if (normCve) {
      tbody.innerHTML = '<tr><td colspan="4" class="muted">'
        + escHtml(normCve) + ' is not in this cached tab. '
        + '<button type="button" class="xs" id="cveLookupBtn">Lookup ' + escHtml(normCve) + ' live in NVD</button> '
        + '<button type="button" class="secondary xs" id="cveManualDirectBtn">Hunt manually</button>'
        + '</td></tr>';
      const lbtn = byId('cveLookupBtn');
      if (lbtn) lbtn.onclick = () => lookupCveLive(normCve);
      const mbtn = byId('cveManualDirectBtn');
      if (mbtn) mbtn.onclick = () => openCveModal({cve_id: normCve});
      return;
    }
    tbody.innerHTML = q
      ? '<tr><td colspan="4" class="muted">No cached CVEs match "' + escHtml(cveFilterQuery.trim()) + '". Use Manual CVE... to hunt it directly.</td></tr>'
      : '<tr><td colspan="4" class="muted">No CVEs in cache for this tab. Try Refresh Feed or Manual CVE.</td></tr>';
    return;
  }
  const rows = [...filtered].sort((a, b) => {
    if (cveSortKey === 'score') {
      const av = (a.is_kev ? 100 : 0) + (Number(a.cvss_score) || 0);
      const bv = (b.is_kev ? 100 : 0) + (Number(b.cvss_score) || 0);
      return cveSortAsc ? av - bv : bv - av;
    }
    const av = String(a[cveSortKey] || '');
    const bv = String(b[cveSortKey] || '');
    return cveSortAsc ? av.localeCompare(bv) : bv.localeCompare(av);
  });
  tbody.innerHTML = rows.map(r => {
    const badges = [
      r.is_kev ? '<span class="kev-pill">KEV</span>' : '',
      r.cvss_score != null ? '<span class="cvss-pill">CVSS ' + escHtml(r.cvss_score) + '</span>' : '',
      r.is_os_cve ? '<span class="os-pill">OS</span>' : '',
    ].filter(Boolean).join(' ');
    const pub = String(r.published || '').slice(0, 10);
    return '<tr data-cve="' + escHtml(r.cve_id) + '">'
      + '<td class="cve-nowrap"><strong>' + escHtml(r.cve_id) + '</strong></td>'
      + '<td>' + escHtml(r.impact_summary) + '</td>'
      + '<td class="cve-nowrap">' + (badges || '—') + '</td>'
      + '<td class="cve-nowrap">' + escHtml(pub) + '</td>'
      + '</tr>';
  }).join('');
  tbody.querySelectorAll('tr[data-cve]').forEach(tr => {
    tr.onclick = () => {
      const item = cveRowsCache.find(x => x.cve_id === tr.dataset.cve);
      openCveModal(item || {cve_id: tr.dataset.cve});
    };
  });
}

async function lookupCveLive(cveId) {
  byId('cveFeedStatus').textContent = 'Looking up ' + cveId + ' live in NVD...';
  try {
    const res = await fetch('/api/cves/lookup?cve_id=' + encodeURIComponent(cveId));
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'CVE lookup failed');
    openCveModal(data);
    byId('cveFeedStatus').textContent = 'Loaded ' + cveId + ' from NVD.';
  } catch (err) {
    byId('cveFeedStatus').textContent = 'Live lookup: ' + err.message + ' — you can still hunt it with Manual CVE.';
    openCveModal({cve_id: cveId});
  }
}

function formatRefreshTimestamp(isoStr) {
  if (!isoStr) return 'not yet';
  const d = new Date(isoStr);
  if (Number.isNaN(d.getTime())) return String(isoStr).slice(0, 19).replace('T', ' ') + ' UTC';
  const utc = d.toISOString().slice(0, 19).replace('T', ' ') + ' UTC';
  try {
    const est = new Intl.DateTimeFormat('en-US', {
      timeZone: 'America/New_York',
      year: 'numeric', month: '2-digit', day: '2-digit',
      hour: '2-digit', minute: '2-digit', second: '2-digit',
      hour12: false, timeZoneName: 'short',
    }).format(d);
    return utc + ' (' + est + ')';
  } catch (_) {
    return utc;
  }
}

async function loadCveFeed(tab, force) {
  cveCurrentTab = tab || cveCurrentTab;
  byId('cvePriorityTabBtn').classList.toggle('secondary', cveCurrentTab !== 'priority');
  byId('cveEmergingTabBtn').classList.toggle('secondary', cveCurrentTab !== 'emerging');
  byId('cveFeedStatus').textContent = force ? 'Refreshing CISA KEV + NVD feeds...' : 'Loading cached CVEs...';
  try {
    const res = await fetch('/api/cves/recent?tab=' + encodeURIComponent(cveCurrentTab) + (force ? '&refresh=1' : ''));
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Failed to load CVE feed');
    cveLoadedOnce = true;
    cveRowsCache = data.cves || [];
    const ts = formatRefreshTimestamp(data.last_refreshed);
    let msg = 'Showing ' + cveRowsCache.length + ' CVEs (KEV: ' + (data.priority_count || 0) + ', NVD: ' + (data.emerging_count || 0) + ') · Last refresh: ' + ts;
    if (data.last_error) msg += ' · Note: ' + data.last_error;
    byId('cveFeedStatus').textContent = msg;
    const accLabel = byId('cveListAccordionLabel');
    if (accLabel) {
      accLabel.textContent = (cveCurrentTab === 'priority' ? 'Priority (KEV)' : 'All Emerging (NVD)') + ' — ' + cveRowsCache.length + ' CVEs (click to toggle)';
    }
    renderCveTable();
  } catch (err) {
    byId('cveFeedStatus').textContent = 'Error: ' + err.message;
  }
}

function openCveModal(item) {
  const isManual = !item || !item.cve_id;
  cveModalIsOs = Boolean(item && item.is_os_cve);
  byId('cveModalTitle').textContent = isManual ? 'Manual Emergent CVE Hunt' : ('Confirm Hunt: ' + item.cve_id);
  byId('cveModalSummary').textContent = isManual
    ? 'Enter a CVE ID and product keyword to run Q1/Q2/Q3 against Splunk.'
    : (item.impact_summary || '');
  byId('cveModalId').value = item && item.cve_id ? item.cve_id : '';
  byId('cveModalId').disabled = !isManual;
  byId('cveModalKeyword').value = item && item.suggested_keyword ? item.suggested_keyword : '';
  byId('cveModalVersion').value = item && item.affected_versions ? item.affected_versions : '';
  byId('cveModalUri').value = '';
  byId('cveModalOsWarn').hidden = !cveModalIsOs;
  const errBox = byId('cveModalError');
  if (errBox) { errBox.hidden = true; errBox.textContent = ''; }
  byId('cveModalKeyword').style.borderColor = '';
  byId('cveModalId').style.borderColor = '';
  byId('cveModalBackdrop').hidden = false;
}

function formatDurationMs(ms) {
  const secs = Math.round((Number(ms) || 0) / 1000);
  if (secs < 60) return secs + 's';
  return Math.floor(secs / 60) + 'm ' + String(secs % 60).padStart(2, '0') + 's';
}

function renderCveResult(data) {
  const v = data.verdict || {};
  const s = v.stats || {};
  const rpt = data.executive_report || {};
  const meta = data.report_meta || {};
  const errs = data.query_errors || {};
  const errKeys = Object.keys(errs);
  const sev = v.severity || 'LOW';
  const versions = (v.version_summary || []).map(row =>
    '<tr><td class="cve-nowrap"><code>' + escHtml(row.detected_version) + '</code></td>'
    + '<td class="cve-nowrap">' + escHtml(row.host_count) + '</td>'
    + '<td class="cve-nowrap">' + escHtml(String(row.classification || '').replace(/_/g, ' ')) + '</td>'
    + '<td>' + escHtml((row.sample_hosts || row.sample_ips || []).slice(0, 3).join(', ')) + '</td></tr>'
  ).join('');
  const steps = (rpt.remediation_steps || []).map(x => '<li>' + escHtml(x) + '</li>').join('');
  const actions = (rpt.prioritized_actions || []).map(x => '<li>' + escHtml(x) + '</li>').join('');
  byId('cveResultArea').innerHTML =
    '<div class="cve-report sev-' + escHtml(sev) + '">'
    + '<div class="cve-report-head">'
    + '<div><span class="sev-badge ' + escHtml(sev) + '">' + escHtml(sev) + '</span>'
    + '<strong style="font-size:.95rem">' + escHtml(data.cve_id) + '</strong>'
    + '<div class="muted" style="font-size:.8rem;margin-top:.15rem">' + escHtml(v.exposure_status || '') + '</div></div>'
    + '<div style="display:flex;align-items:center;gap:.45rem">'
    + '<span class="pill review">' + escHtml(formatDurationMs(data.elapsed_ms)) + ' · ' + escHtml(meta.redacted_token_count || 0) + ' tokens redacted</span>'
    + '<button type="button" class="secondary xs" id="cveReportClearBtn" title="Clear report">× Clear</button>'
    + '</div>'
    + '</div>'
    + '<div class="cve-kpi-grid">'
    + '<div class="cve-kpi"><small>Q1 Confirmed</small><strong>' + escHtml(s.q1_hits || 0) + ' hits</strong><span>' + escHtml(s.q1_unique_hosts || 0) + ' hosts</span></div>'
    + '<div class="cve-kpi"><small>Tenable Plugins</small><strong>' + escHtml(s.q1_plugins_count || 0) + '</strong><span>in sc:plugin</span></div>'
    + '<div class="cve-kpi"><small>Q2 Inventory</small><strong>' + escHtml(s.q2_hits || 0) + ' hits</strong><span>' + escHtml(s.q2_unique_hosts || 0) + ' hosts</span></div>'
    + '<div class="cve-kpi"><small>Q3 Active (72h)</small><strong>' + escHtml(s.q3_hits || 0) + ' hits</strong><span>WAF/IPS/nix</span></div>'
    + '<div class="cve-kpi"><small>Needs Verify</small><strong>' + escHtml(s.q2_needs_verification || 0) + '</strong><span>hosts</span></div>'
    + '</div>'
    + (v.plugin_coverage_note ? '<div class="muted" style="font-size:.78rem;padding:.4rem .6rem;background:rgba(15,23,42,.65);border-radius:6px;border:1px solid rgba(51,65,85,.45)"><strong>Plugin Coverage:</strong> ' + escHtml(v.plugin_coverage_note) + '</div>' : '')
    + (errKeys.length ? '<div class="muted" style="color:#fb7185;font-size:.76rem;margin-top:.45rem">Query errors: ' + escHtml(JSON.stringify(errs)) + '</div>' : '')
    + '<div class="cve-two-col">'
    + '<div class="cve-section"><h4>Executive Summary</h4><p>' + escHtml(rpt.executive_summary || '') + '</p></div>'
    + '<div class="cve-section"><h4>Business Impact</h4><p>' + escHtml(rpt.business_impact || '') + '</p></div>'
    + '</div>'
    + '<div class="cve-section"><h4>Exposed Assets</h4><p>' + escHtml(rpt.exposed_assets_summary || '') + '</p></div>'
    + (versions ? '<div class="cve-section"><h4>Version Breakdown</h4><div class="cve-table-wrap" style="max-height:11rem;margin-top:.35rem"><table class="cve-table"><thead><tr><th>Version</th><th>Hosts</th><th>Status</th><th>Sample Hosts</th></tr></thead><tbody>' + versions + '</tbody></table></div></div>' : '')
    + (steps ? '<div class="cve-section"><h4>Remediation Steps</h4><ul>' + steps + '</ul></div>' : '')
    + (actions ? '<div class="cve-section"><h4>Recommended Next Actions</h4><ul>' + actions + '</ul></div>' : '')
    + '</div>';
  const clrBtn = byId('cveReportClearBtn');
  if (clrBtn) clrBtn.onclick = () => { byId('cveResultArea').innerHTML = ''; };
}

byId('cvePriorityTabBtn').onclick = () => loadCveFeed('priority', false);
byId('cveEmergingTabBtn').onclick = () => loadCveFeed('emerging', false);
byId('cveRefreshBtn').onclick = () => loadCveFeed(cveCurrentTab, true);
function normalizeCveInput(raw) {
  const s = String(raw || '').trim().toUpperCase();
  const yr = String(new Date().getUTCFullYear());
  if (/^\d{4}-\d{4,}$/.test(s)) return 'CVE-' + s;
  if (/^CVE-\d{4}-\d{4,}$/.test(s)) return s;
  if (/^\d{4,}$/.test(s)) return 'CVE-' + yr + '-' + s;
  return s;
}

byId('cveManualBtn').onclick = () => {
  const prefill = normalizeCveInput(byId('cveSearchInput').value || '');
  openCveModal(/^CVE-\d{4}-\d{4,}$/.test(prefill) ? {cve_id: prefill} : null);
};
byId('cveSearchInput').addEventListener('input', e => {
  cveFilterQuery = e.target.value || '';
  renderCveTable();
});
byId('cveSearchClear').onclick = () => {
  cveFilterQuery = '';
  byId('cveSearchInput').value = '';
  byId('cveResultArea').innerHTML = '';
  const acc = byId('cveListAccordion');
  if (acc) acc.open = true;
  renderCveTable();
};
byId('cveModalCancel').onclick = () => { byId('cveModalBackdrop').hidden = true; };
document.querySelectorAll('#cvePanel th[data-sort]').forEach(th => {
  th.onclick = () => {
    const k = th.dataset.sort;
    if (cveSortKey === k) cveSortAsc = !cveSortAsc;
    else { cveSortKey = k; cveSortAsc = false; }
    renderCveTable();
  };
});
function cveConsoleLine(kind, text) {
  const term = byId('activity');
  if (!term) return;
  const now = new Date();
  const ts = [now.getHours(), now.getMinutes(), now.getSeconds()].map(n => String(n).padStart(2, '0')).join(':');
  const div = document.createElement('div');
  div.className = 'tline cve-block ' + (kind || 'meta');
  div.innerHTML = '<span class="ts">' + ts + '</span>' + escHtml(text);
  term.appendChild(div);
  term.scrollTop = term.scrollHeight;
}

function setCveConsoleState(state, stageText, modeText, pct, live) {
  const pill = byId('statePill');
  if (pill) {
    pill.textContent = state.toUpperCase();
    pill.className = 'pill ' + (state === 'running' ? 'running' : state === 'completed' ? 'completed' : state === 'failed' ? 'failed' : 'review');
  }
  const st = byId('stage'); if (st) st.textContent = stageText;
  const sm = byId('streamMode'); if (sm) sm.textContent = modeText;
  const br = byId('bar'); if (br) br.style.width = (pct || 0) + '%';
  const dot = byId('liveDot'); if (dot) dot.classList.toggle('live', Boolean(live));
}

byId('cveModalRun').onclick = async () => {
  const cveId = normalizeCveInput(byId('cveModalId').value || '');
  const keyword = (byId('cveModalKeyword').value || '').trim();
  const versionRange = (byId('cveModalVersion').value || '').trim();
  const uriPattern = (byId('cveModalUri').value || '').trim();
  const lookbackDays = Number(byId('cveModalDays').value) || 7;
  const errBox = byId('cveModalError');
  byId('cveModalKeyword').style.borderColor = '';
  byId('cveModalId').style.borderColor = '';
  if (errBox) { errBox.hidden = true; errBox.textContent = ''; }
  if (!cveId || !keyword) {
    const missing = !cveId ? 'CVE ID' : 'Product keyword (e.g. samba, tomcat, openssl)';
    if (errBox) {
      errBox.textContent = 'Please enter ' + missing + ' before running.';
      errBox.hidden = false;
    }
    const focusEl = !cveId ? byId('cveModalId') : byId('cveModalKeyword');
    focusEl.style.borderColor = '#e11d48';
    focusEl.focus();
    return;
  }
  byId('cveModalRun').disabled = true;
  byId('cveResultArea').innerHTML = '<div class="cve-report" style="margin-top:.6rem"><strong>Running parallel Splunk queries</strong> (Q1, tenable:sc:plugin, Q2, Q3) for ' + escHtml(cveId) + '...</div>';
  byId('cveModalBackdrop').hidden = true;
  const acc = byId('cveListAccordion');
  if (acc) acc.open = false;
  byId('cveResultArea').scrollIntoView({behavior: 'smooth', block: 'nearest'});

  const term = byId('activity');
  if (term) term.innerHTML = '';
  const startedMs = Date.now();
  if (byId('elapsedEl')) byId('elapsedEl').textContent = '00:00';
  const timerId = setInterval(() => {
    const secs = Math.floor((Date.now() - startedMs) / 1000);
    const el = byId('elapsedEl');
    if (el) el.textContent = String(Math.floor(secs / 60)).padStart(2, '0') + ':' + String(secs % 60).padStart(2, '0');
  }, 500);
  setCveConsoleState('running', 'Hunting ' + cveId + ' (' + keyword + ') — Q1, plugin check, Q2, Q3 in parallel...', 'CVE Hunt', 25, true);
  cveConsoleLine('cmd', 'cve_hunt --cve ' + cveId + ' --keyword "' + keyword + '" --lookback ' + lookbackDays + 'd' + (uriPattern ? ' --uri "' + uriPattern + '"' : ''));
  cveConsoleLine('meta', 'Dispatching 4 read-only Splunk REST searches (jobs/export) in parallel:');
  cveConsoleLine('spl', '  [Q1 Confirmed]   index=tenable sourcetype=tenable:sc:vuln state=open cve="*' + cveId.toLowerCase() + '*"');
  cveConsoleLine('spl', '  [Q1b Plugins]    index=tenable sourcetype=tenable:sc:plugin cve="*' + cveId.toLowerCase() + '*"');
  cveConsoleLine('spl', cveModalIsOs ? '  [Q2 Inventory]   skipped (OS / kernel CVE)' : ('  [Q2 Inventory]   index=tenable pluginID IN (20811, 22869, 10107, 22964) "' + keyword + '"'));
  cveConsoleLine('spl', '  [Q3 Exploits]    index IN (citrix, f5_bigip, nix) ' + (uriPattern ? ('("' + cveId + '" OR "' + uriPattern + '")') : ('"' + cveId + '"')) + ' (72h)');
  cveConsoleLine('meta', 'Waiting for Splunk REST export responses...');
  try {
    const res = await fetch('/api/cves/' + encodeURIComponent(cveId) + '/investigate', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({
        product_keyword: keyword,
        version_range: versionRange,
        uri_or_pattern: uriPattern,
        lookback_days: lookbackDays,
        is_os_cve: cveModalIsOs,
        model: byId('modelSelect').value || 'mock',
      }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Investigation failed');
    renderCveResult(data);
    const q = data.queries || {};
    const v = data.verdict || {};
    const s = v.stats || {};
    const meta = data.report_meta || {};
    const rpt = data.executive_report || {};
    cveConsoleLine('banner', '=== SPLUNK QUERY RESULTS (' + data.elapsed_ms + ' ms) ===');
    [['Q1 Confirmed (tenable:sc:vuln)', q.q1_confirmed], ['Q1b Plugin Coverage (tenable:sc:plugin)', q.q1_plugins], ['Q2 Inventory Pivot (20811/22869/10107/22964)', q.q2_inventory], ['Q3 Active Exploitation (citrix/f5_bigip/nix, 72h)', q.q3_exploitation]].forEach(([label, obj]) => {
      if (!obj) return;
      cveConsoleLine('highlight', label + ': ' + (obj.skipped ? 'skipped (OS CVE)' : ((obj.count || 0) + ' rows')));
      if (obj.spl) cveConsoleLine('spl', '  SPL: ' + obj.spl);
    });
    Object.entries(data.query_errors || {}).forEach(([k, msg]) => cveConsoleLine('error', 'Query error [' + k + ']: ' + msg));
    if (v.plugin_coverage_note) cveConsoleLine('meta', 'Plugin Coverage: ' + v.plugin_coverage_note);
    cveConsoleLine('banner', '=== VERDICT & EXECUTIVE REPORT ===');
    cveConsoleLine('meta', 'TokenVault redaction: ' + (meta.redacted_token_count || 0) + ' tokens masked before LLM (' + (meta.provider || 'deterministic') + ')');
    cveConsoleLine(v.severity === 'CRITICAL' ? 'error' : 'highlight', 'Verdict: ' + (v.exposure_status || ''));
    if (rpt.executive_summary) cveConsoleLine('row', 'Summary: ' + rpt.executive_summary);
    (rpt.prioritized_actions || []).forEach(a => cveConsoleLine('meta', 'Next action: ' + a));
    if (byId('result')) byId('result').textContent = JSON.stringify(data, null, 2);
    setCveConsoleState('completed', v.exposure_status || ('Completed ' + cveId), 'Done', 100, false);
  } catch (err) {
    byId('cveResultArea').innerHTML = '<div class="cve-report sev-CRITICAL"><strong>Error:</strong> ' + escHtml(err.message) + '</div>';
    cveConsoleLine('error', 'CVE Hunt failed: ' + err.message);
    setCveConsoleState('failed', 'CVE Hunt failed: ' + err.message, 'Error', 100, false);
  } finally {
    clearInterval(timerId);
    byId('cveModalRun').disabled = false;
  }
};

byId('redactBtn').onclick = async () => {
  const raw = byId('redactInput').value || '';
  if (!raw.trim()) {
    byId('redactStatus').textContent = 'Paste some text first.';
    return;
  }
  byId('redactBtn').disabled = true;
  byId('redactStatus').textContent = 'Redacting locally...';
  try {
    const res = await fetch('/api/redact', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({text: raw}),
    });
    const data = await res.json();
    if (!res.ok) {
      byId('redactStatus').textContent = 'Error: ' + (data.error || 'Redaction failed.');
      return;
    }
    byId('redactOutput').value = data.redacted_text || '';
    byId('redactCopyBtn').disabled = !(data.redacted_text || '').length;
    const kinds = Object.entries(data.kinds || {}).map(([k, v]) => k + ': ' + v).join(', ') || 'none';
    const findings = data.audit_findings || [];
    const auditLabel = findings.length === 0 ? 'Audit: PASS (0 leaks)' : 'Audit: ' + findings.length + ' pattern match(es) remaining';
    byId('redactStatus').textContent = 'Masked ' + (data.token_count || 0) + ' token(s) (' + kinds + ') · ' + auditLabel;
  } catch (err) {
    byId('redactStatus').textContent = 'Error: ' + err.message;
  } finally {
    byId('redactBtn').disabled = false;
  }
};
byId('redactCopyBtn').onclick = async () => {
  const out = byId('redactOutput').value || '';
  if (!out) return;
  try {
    await navigator.clipboard.writeText(out);
    byId('redactCopyBtn').textContent = 'Copied!';
    setTimeout(() => { byId('redactCopyBtn').textContent = 'Copy Redacted'; }, 1500);
  } catch (_) {
    byId('redactOutput').select();
    document.execCommand('copy');
  }
};
byId('redactClearBtn').onclick = () => {
  byId('redactInput').value = '';
  byId('redactOutput').value = '';
  byId('redactStatus').textContent = '';
  byId('redactCopyBtn').disabled = true;
};

byId('file').onchange = async () => {
  const f = byId('file').files[0];
  if (f) byId('evidence').value = await f.text();
};

function fmtClock(sec) {
  const s = Math.max(0, Math.floor(sec));
  return String(Math.floor(s / 60)).padStart(2, '0') + ':' + String(s % 60).padStart(2, '0');
}

function startElapsedTicker(initialSeconds) {
  stopElapsedTicker();
  runStartedMs = Date.now() - (initialSeconds || 0) * 1000;
  elapsedEl.textContent = fmtClock(initialSeconds || 0);
  elapsedTimer = setInterval(() => {
    elapsedEl.textContent = fmtClock((Date.now() - runStartedMs) / 1000);
  }, 500);
}

function stopElapsedTicker(finalSeconds) {
  if (elapsedTimer) { clearInterval(elapsedTimer); elapsedTimer = null; }
  if (typeof finalSeconds === 'number') elapsedEl.textContent = fmtClock(finalSeconds);
}

function clearTerminal() {
  activityEl.innerHTML = '';
  renderedSeq = 0;
  allEvents = [];
}

function appendTerminalEvent(ev) {
  if (ev.seq <= renderedSeq) return;
  renderedSeq = ev.seq;
  allEvents.push(ev);
  const filter = byId('termFilter').value.trim().toLowerCase();
  if (filter && !ev.text.toLowerCase().includes(filter)) return;
  activityEl.appendChild(buildLineNode(ev));
  if (autoFollow) activityEl.scrollTop = activityEl.scrollHeight;
}

function buildLineNode(ev) {
  const div = document.createElement('div');
  div.className = 'tline ' + (ev.kind || 'log');
  if (showTimestamps && ev.ts) {
    const ts = document.createElement('span');
    ts.className = 'ts';
    ts.textContent = '[' + ev.ts + ']';
    div.appendChild(ts);
  }
  div.appendChild(document.createTextNode(ev.text));
  return div;
}

function rerenderTerminal() {
  const filter = byId('termFilter').value.trim().toLowerCase();
  activityEl.innerHTML = '';
  if (!allEvents.length) {
    activityEl.innerHTML = '<div class="term-empty">Ready. Paste evidence or load a file on the left, then click Stage &amp; Run Live.</div>';
    return;
  }
  const frag = document.createDocumentFragment();
  for (const ev of allEvents) {
    if (!filter || ev.text.toLowerCase().includes(filter)) frag.appendChild(buildLineNode(ev));
  }
  activityEl.appendChild(frag);
  if (autoFollow) activityEl.scrollTop = activityEl.scrollHeight;
}

byId('termFilter').oninput = rerenderTerminal;
activityEl.onscroll = () => {
  const nearBottom = activityEl.scrollHeight - activityEl.scrollTop - activityEl.clientHeight < 28;
  autoFollow = nearBottom;
};
byId('copyLogBtn').onclick = async () => {
  const text = allEvents.map(e => (showTimestamps ? '[' + e.ts + '] ' : '') + e.text).join('\n');
  await navigator.clipboard.writeText(text);
  byId('copyLogBtn').textContent = 'Copied';
  setTimeout(() => byId('copyLogBtn').textContent = 'Copy', 1200);
};
byId('downloadLogBtn').onclick = () => {
  const text = allEvents.map(e => '[' + (e.ts || '') + '] ' + e.text).join('\n');
  const blob = new Blob([text], {type: 'text/plain'});
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'splunk-investigator-' + (jobId || 'console') + '.log';
  a.click();
};
byId('copyClosureBtn').onclick = async () => {
  await navigator.clipboard.writeText(byId('closureNote').textContent);
  byId('copyClosureBtn').textContent = 'Copied';
  setTimeout(() => byId('copyClosureBtn').textContent = 'Copy closure note', 1200);
};
byId('copyRedactedAuditBtn').onclick = async () => {
  await navigator.clipboard.writeText(byId('redactedAuditContent').textContent);
  byId('copyRedactedAuditBtn').textContent = 'Copied';
  setTimeout(() => byId('copyRedactedAuditBtn').textContent = 'Copy redacted audit JSON', 1200);
};

function closeStream() {
  if (eventSource) { eventSource.close(); eventSource = null; }
  if (pollTimer) { clearTimeout(pollTimer); pollTimer = null; }
}

function renderStatus(data) {
  currentJobState = data.state;
  stageEl.textContent = data.stage || data.state;
  const pct = data.progress_percent || 0;
  barEl.style.width = pct + '%';
  barEl.textContent = pct > 0 ? (pct + '%') : '';
  barEl.className = data.state === 'completed' ? 'done' : (data.state === 'failed' || data.state === 'cancelled' ? 'fail' : '');
  statePill.textContent = (data.state || 'idle').toUpperCase();
  statePill.className = 'pill ' + (data.state || 'review');
  cancelBtn.hidden = data.state !== 'running';
  liveDot.className = 'dot ' + (data.state === 'running' ? 'live' : (data.state === 'failed' || data.state === 'cancelled' ? 'err' : ''));

  lastJobState = String(data.state || '');
  if (data.state === 'running') {
    if (!elapsedTimer) startElapsedTicker(data.elapsed_seconds || 0);
  } else {
    stopElapsedTicker(data.elapsed_seconds || 0);
  }
  syncConsoleVisibility();

  if (Array.isArray(data.events)) {
    for (const ev of data.events) appendTerminalEvent(ev);
  }

  if (data.token_usage && typeof data.token_usage === 'object') {
    const u = data.token_usage;
    const fmt = n => (typeof n === 'number' ? n.toLocaleString() : '—');
    tokenUsageBar.hidden = false;
    tokenUsageText.innerHTML = 'Actual API tokens: <strong>' + fmt(u.turn_in) + '</strong> in · <strong>' + fmt(u.turn_out) + '</strong> out · Session total: <strong>' + fmt(u.session_total) + '</strong> (' + (u.calls || 0) + ' calls)';
    if (typeof u.context_window === 'number' && u.context_window > 0 && typeof u.turn_in === 'number') {
      const pct = ((u.turn_in / u.context_window) * 100).toFixed(1);
      contextWindowText.innerHTML = 'Context window: <strong>' + fmt(u.turn_in) + ' / ' + fmt(u.context_window) + '</strong> (' + pct + '%)';
    } else {
      contextWindowText.innerHTML = 'Context window: <strong>' + fmt(u.turn_in) + ' / unknown</strong> (not reported by gateway)';
    }
  } else {
    tokenUsageBar.hidden = true;
  }

  if (data.assessment) {
    renderAssessment(data.assessment, data.report_path, data.submission);
  } else {
    byId('assessmentCard').style.display = 'none';
  }
  const auditDrawer = byId('redactedAuditDrawer');
  if (data.redacted_audit && typeof data.redacted_audit === 'object') {
    const audit = data.redacted_audit;
    const summary = audit.redaction_summary || {};
    const kinds = summary.kinds || {};
    const kindText = Object.keys(kinds).map(k => k + ': ' + kinds[k]).join(', ') || 'none';
    auditDrawer.hidden = false;
    byId('redactedAuditPill').textContent = (summary.token_count || 0) + ' tokens masked';
    byId('redactedAuditMeta').textContent =
      'Masked kinds: ' + kindText +
      (data.redacted_audit_path ? ' · File: ' + data.redacted_audit_path : '');
    byId('redactedAuditContent').textContent = JSON.stringify(audit, null, 2);
  } else {
    auditDrawer.hidden = true;
  }
  resultEl.textContent = JSON.stringify(data, null, 2);
}

function renderAssessment(a, reportPath, submission) {
  byId('assessmentCard').style.display = 'block';
  if (byId('wsAssessmentDot')) byId('wsAssessmentDot').hidden = false;
  if (typeof setWorkspaceTab === 'function') setWorkspaceTab('assessment');
  const items = [
    ['Verdict', a.verdict || '-'],
    ['Confidence', a.confidence != null ? Math.round(Number(a.confidence) * 100) + '%' : '-'],
    ['Recommended Status', a.recommended_status || '-'],
    ['Disposition', a.recommended_disposition || '-'],
  ];
  byId('assessmentGrid').innerHTML = items.map(([k, v]) => '<div class="kv"><small>' + k + '</small><strong>' + String(v) + '</strong></div>').join('');
  byId('verdictSummary').textContent = a.verdict_summary || '-';
  byId('closureNote').textContent = a.closure_note || '-';
  byId('tuningRec').textContent = a.tuning_recommendation || '-';
  byId('reportPathText').textContent = reportPath ? 'Report: ' + reportPath : '';

  const compCard = byId('closureComparisonCard');
  const notable = (submission && submission.type === 'notable' && submission.notable) ? submission.notable : null;
  lastAssessmentContext = {
    notable: notable,
    assessment: a || null,
    closureNote: String((a && a.closure_note) || '').trim(),
  };
  const editBtn = byId('openEditNotableBtn');
  if (editBtn) {
    const eid = notable ? (notable.event_id || notable.eventId || '') : '';
    editBtn.hidden = !eid;
  }
  const activeRuleName = notable ? String(notable.search_name || notable.rule_name || notable.rule_title || '').trim() : '';
  if (activeRuleName && byId('ruleNameInput')) {
    byId('ruleNameInput').value = activeRuleName;
    if (byId('ruleEditorMeta') && !loadedRuleDef) {
      byId('ruleEditorMeta').textContent = 'Ready: ' + activeRuleName;
    }
  }
  const priorStatus = notable ? String(notable.status_label || notable.status || '').trim() : '';
  const priorDisp = notable ? String(notable.disposition_label || '').trim() : '';
  const priorOwner = notable ? String(notable.owner || '').trim() : '';
  const priorComment = notable ? String(notable.comment || '').trim() : '';
  const isClosed = /closed|resolved/i.test(priorStatus) || Boolean(priorDisp) || Boolean(priorComment);
  if (notable && isClosed) {
    compCard.hidden = false;
    byId('priorClosureMeta').textContent =
      'Status: ' + (priorStatus || '-') +
      ' · Disposition: ' + (priorDisp || '-') +
      ' · Owner: ' + (priorOwner || '-');
    byId('priorClosureComment').textContent = priorComment || '(No analyst closure comment recorded on this notable.)';

    const confPct = a.confidence != null ? Math.round(Number(a.confidence) * 100) + '%' : '-';
    const aiDisp = String(a.recommended_disposition || '').trim();
    byId('aiClosureMeta').textContent =
      'Verdict: ' + (a.verdict || '-') + ' (' + confPct + ')' +
      ' · Status: ' + (a.recommended_status || '-') +
      ' · Disposition: ' + (aiDisp || '-');
    byId('aiClosureNote').textContent = a.closure_note || '-';

    const pill = byId('compareMatchPill');
    const normPrior = priorDisp.toLowerCase();
    const normAi = aiDisp.toLowerCase();
    if (normPrior && normAi && normPrior === normAi) {
      pill.textContent = 'DISPOSITION MATCH';
      pill.className = 'pill match';
    } else if (normPrior && normAi && normAi !== 'undetermined') {
      pill.textContent = 'DISPOSITION DIFFERS';
      pill.className = 'pill diff';
    } else {
      pill.textContent = 'COMPARE';
      pill.className = 'pill compare';
    }
  } else {
    compCard.hidden = true;
  }
}

function connectStream(id) {
  closeStream();
  streamMode.textContent = 'SSE live stream';
  const es = new EventSource('/api/submissions/' + id + '/events?since=' + renderedSeq);
  eventSource = es;
  es.addEventListener('line', ev => {
    const payload = JSON.parse(ev.data);
    appendTerminalEvent(payload);
  });
  es.addEventListener('status', ev => {
    const payload = JSON.parse(ev.data);
    renderStatus(payload);
  });
  es.addEventListener('done', ev => {
    const payload = JSON.parse(ev.data);
    renderStatus(payload);
    streamMode.textContent = 'Stream finished';
    closeStream();
    loadHistory();
  });
  es.onerror = () => {
    closeStream();
    if (currentJobState === 'running') {
      streamMode.textContent = 'Polling fallback';
      pollOnce(id);
    }
  };
}

async function pollOnce(id) {
  try {
    const res = await fetch('/api/submissions/' + id);
    if (!res.ok) return;
    const data = await res.json();
    renderStatus(data);
    if (data.state === 'running') pollTimer = setTimeout(() => pollOnce(id), 1000);
  } catch (_) {}
}

function friendlyFetchError(err, fallback) {
  const raw = (err && err.message) ? String(err.message) : '';
  if (/failed to fetch|networkerror|load failed/i.test(raw)) {
    return 'Cannot reach local server (' + location.origin + '). Start or restart the app with START.bat, then refresh this page.';
  }
  return raw || fallback || 'Request failed.';
}

async function stageJob(url, body, autoStart) {
  try {
    stageEl.textContent = 'Staging investigation...';
    const response = await fetch(url, {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)});
    const data = await response.json();
    if (!response.ok) {
      const msg = data.error || ('Request failed (' + response.status + ')');
      stageEl.textContent = 'Error: ' + msg;
      alert(msg);
      return;
    }
    closeStream();
    clearTerminal();
    jobId = data.id;
    consoleOriginTab = currentTopTab;
    byId('details').textContent = JSON.stringify(data.submission, null, 2);
    byId('reviewBox').hidden = false;
    byId('confirmStartBtn').disabled = false;
    renderStatus(data);
    if (autoStart) {
      await startCurrentJob();
    }
  } catch (err) {
    const msg = friendlyFetchError(err, 'Unable to stage investigation');
    stageEl.textContent = 'Error: ' + msg;
    alert(msg);
  }
}

async function startCurrentJob() {
  if (!jobId) return;
  byId('confirmStartBtn').disabled = true;
  try {
    const started = await fetch('/api/submissions/' + jobId + '/start', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({
        model: byId('modelSelect').value,
        thinking_effort: byId('thinkingEffort').value || 'default',
        conclusion_model: byId('conclusionModelSelect').value || '',
        live: true,
      }),
    });
    const data = await started.json();
    if (!started.ok) {
      alert(data.error || 'Unable to start');
      byId('confirmStartBtn').disabled = false;
      return;
    }
    byId('reviewBox').hidden = true;
    renderStatus(data);
    connectStream(jobId);
  } catch (err) {
    const msg = friendlyFetchError(err, 'Unable to start investigation');
    stageEl.textContent = 'Error: ' + msg;
    byId('confirmStartBtn').disabled = false;
    alert(msg);
  }
}

byId('confirmStartBtn').onclick = startCurrentJob;
byId('discardReviewBtn').onclick = () => { byId('reviewBox').hidden = true; };

cancelBtn.onclick = async () => {
  if (!jobId) return;
  cancelBtn.disabled = true;
  await fetch('/api/submissions/' + jobId + '/cancel', {method: 'POST'});
  cancelBtn.disabled = false;
};

function adHocPayload() {
  const f = byId('file').files[0];
  return {
    evidence: byId('evidence').value,
    source_name: f ? f.name : 'pasted-evidence.log',
    earliest: byId('earliest').value,
    latest: byId('latest').value,
    host: byId('host').value,
    user: byId('user').value,
    retain_unredacted_local_copy: byId('retainLocal').checked,
    model: byId('modelSelect').value,
    live: true,
  };
}

byId('submission').onsubmit = async ev => {
  ev.preventDefault();
  await stageJob('/api/submissions', adHocPayload(), false);
};
byId('stageAndRunBtn').onclick = async () => {
  await stageJob('/api/submissions', adHocPayload(), true);
};

function renderNotableOptions() {
  const family = byId('notableFamily').value;
  const filtered = rows
    .map((row, i) => ({row, idx: i}))
    .filter(item => !family || (item.row._alert_family || '') === family);
  const listEl = byId('notablesList');
  if (!filtered.length) {
    byId('notables').value = '';
    listEl.innerHTML = '<span class="muted">No notables match filter.</span>';
    byId('stageNotable').disabled = true;
    byId('runNotable').disabled = true;
    showNotable();
    return;
  }
  const currentVal = byId('notables').value;
  const selectedIdx = filtered.some(item => String(item.idx) === currentVal) ? currentVal : String(filtered[0].idx);
  byId('notables').value = selectedIdx;
  listEl.innerHTML = filtered.map(item => {
    const r = item.row;
    const active = String(item.idx) === selectedIdx ? ' active' : '';
    const status = r.status_label || r.status || '';
    const tag = (r._contract_registered ? '[READY]' : '[NEW]') + (status ? ' [' + escapeHtml(status) + ']' : '');
    const title = escapeHtml(r._display_title || r.search_name || r.title || '-');
    const meta = escapeHtml((r._time || '-') + ' · ' + (r._affected_host || r.user || r.dest || 'no entity'));
    return '<div class="notable-item' + active + '" data-idx="' + item.idx + '">' +
      '<span style="min-width:0;overflow-wrap:anywhere"><strong>' + tag + ' ' + title + '</strong><br><span class="muted">' + meta + '</span></span>' +
      '</div>';
  }).join('');
  listEl.querySelectorAll('.notable-item').forEach(el => {
    el.onclick = () => {
      byId('notables').value = el.dataset.idx;
      listEl.querySelectorAll('.notable-item').forEach(n => n.classList.remove('active'));
      el.classList.add('active');
      showNotable();
    };
  });
  byId('stageNotable').disabled = false;
  byId('runNotable').disabled = false;
  showNotable();
}

async function fetchNotables(force) {
  byId('loadNotables').disabled = true;
  byId('refreshNotables').disabled = true;
  try {
    const status = encodeURIComponent(byId('notableStatus').value || 'open');
    const res = await fetch('/api/notables?status=' + status + (force ? '&refresh=1' : ''));
    const data = await res.json();
    if (!res.ok) {
      const msg = data.error || 'Failed to load notables';
      byId('notablesList').innerHTML = '<span style="color:#fda4af">' + escapeHtml(msg) + '</span>';
      byId('notableContractBadge').textContent = '';
      return;
    }
    rows = data.notables || [];
    const counts = {};
    for (const row of rows) {
      const fam = row._alert_family || 'Other';
      counts[fam] = (counts[fam] || 0) + 1;
    }
    const families = Object.keys(counts).sort();
    byId('notableFamily').innerHTML =
      '<option value="">All alert families (' + rows.length + ')</option>' +
      families.map(f => '<option value="' + escapeHtml(f) + '">' + escapeHtml(f) + ' (' + counts[f] + ')</option>').join('');
    renderNotableOptions();
  } catch (err) {
    const msg = friendlyFetchError(err, 'Failed to load notables');
    byId('notablesList').innerHTML = '<span style="color:#fda4af">' + escapeHtml(msg) + '</span>';
    byId('notableContractBadge').textContent = '';
  } finally {
    byId('loadNotables').disabled = false;
    byId('refreshNotables').disabled = false;
  }
}

async function showNotable() {
  const idx = byId('notables').value;
  if (idx === '' || !rows[idx]) { byId('notableDetails').textContent = 'No notable selected.'; return; }
  const row = rows[idx];
  byId('notableDetails').textContent = JSON.stringify(row, null, 2);
  const contractReady = !!row._contract_registered;
  byId('notableContractBadge').textContent = contractReady
    ? 'Registered executable contract: ' + row._playbook_id
    : 'No playbook.json yet; a conservative local playbook will be auto-generated from Turn-0 metadata on launch.';
  byId('stageNotable').disabled = false;
  byId('runNotable').disabled = false;
  const eventId = row.event_id || row.eventId || '';
  const assignBox = byId('notableAssignBox');
  if (assignBox) {
    assignBox.hidden = !eventId;
    byId('notableCurrentOwner').textContent = 'Current owner: ' + (row.owner || 'unassigned');
    byId('assignOwnerInput').value = defaultOwnerDisplayValue();
    byId('assignCommentInput').value = '';
    byId('assignStatusSelect').value = '';
    byId('assignNotableStatus').textContent = '';
    byId('assignNotableStatus').className = 'status-msg';
  }
  const ruleName = row.search_name || row.rule_name || row.rule_title || '';
  const ruleActionRow = byId('notableRuleActionRow');
  if (ruleActionRow) {
    ruleActionRow.hidden = !ruleName;
  }
  if (ruleName) {
    const res = await fetch('/api/sop?rule=' + encodeURIComponent(ruleName));
    if (res.ok) {
      const sop = await res.json();
      byId('sopPreviewWrap').hidden = !sop.sop_found;
      if (sop.sop_found) byId('sopPreview').textContent = sop.sop_filename + '\n\n' + sop.sop_excerpt;
    }
  }
}
byId('loadNotables').onclick = () => fetchNotables(false);
byId('refreshNotables').onclick = () => fetchNotables(true);
byId('notableStatus').onchange = () => fetchNotables(false);
byId('notableFamily').onchange = renderNotableOptions;
byId('stageNotable').onclick = () => {
  const row = rows[byId('notables').value];
  if (!row) { stageEl.textContent = 'Select a notable first (click Load notables).'; return; }
  stageJob('/api/notable-submissions', {...row, _model: byId('modelSelect').value}, false);
};
byId('runNotable').onclick = () => {
  const row = rows[byId('notables').value];
  if (!row) { stageEl.textContent = 'Select a notable first (click Load notables).'; return; }
  stageJob('/api/notable-submissions', {...row, _model: byId('modelSelect').value}, true);
};

if (byId('demoBtn')) {
  byId('demoBtn').onclick = async () => {
    await stageJob('/api/demo-stream', {model: byId('modelSelect').value}, true);
  };
}

function escapeHtml(text) {
  return String(text ?? '').replace(/[&<>"']/g, ch => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  }[ch]));
}

let selectedHistoryIds = new Set();

function syncHistoryBatchButtons() {
  const count = selectedHistoryIds.size;
  byId('batchArchiveBtn').disabled = count === 0;
  byId('batchUnarchiveBtn').disabled = count === 0;
  byId('batchDeleteBtn').disabled = count === 0;
  byId('batchArchiveBtn').textContent = count ? ('Archive (' + count + ')') : 'Archive';
  byId('batchUnarchiveBtn').textContent = count ? ('Unarchive (' + count + ')') : 'Unarchive';
  byId('batchDeleteBtn').textContent = count ? ('Delete (' + count + ')') : 'Delete selected';
}

async function loadHistory() {
  const res = await fetch('/api/submissions');
  if (!res.ok) return;
  const data = await res.json();
  const allJobs = data.jobs || [];
  const famSel = byId('historyFamilyFilter');
  const prevFam = famSel.value || '';
  const famCounts = {};
  for (const j of allJobs) {
    const fam = j.alert_family || 'Other';
    famCounts[fam] = (famCounts[fam] || 0) + 1;
  }
  const famKeys = Object.keys(famCounts).sort();
  famSel.innerHTML = '<option value="">All alert types (' + allJobs.length + ')</option>' +
    famKeys.map(f => '<option value="' + escapeHtml(f) + '">' + escapeHtml(f) + ' (' + famCounts[f] + ')</option>').join('');
  if (prevFam && famCounts[prevFam]) famSel.value = prevFam;

  const list = byId('historyList');
  const workflowVal = (byId('historyWorkflowFilter') && byId('historyWorkflowFilter').value) || 'all';
  const filterVal = (byId('historyFilter') && byId('historyFilter').value) || 'all';
  const archiveVal = (byId('historyArchiveFilter') && byId('historyArchiveFilter').value) || 'active';
  const tuningVal = (byId('historyTuningFilter') && byId('historyTuningFilter').value) || 'all';
  const statusVal = (byId('historyStatusFilter') && byId('historyStatusFilter').value) || 'all';
  const familyVal = famSel.value || '';
  const visibleJobs = allJobs.filter(j => {
    if (workflowVal !== 'all' && (j.workflow || 'Ad hoc evidence') !== workflowVal) return false;
    if (filterVal === 'auto' && !j.auto_triaged) return false;
    if (filterVal === 'manual' && j.auto_triaged) return false;
    if (archiveVal === 'active' && j.archived) return false;
    if (archiveVal === 'archived' && !j.archived) return false;
    if (tuningVal === 'needs_tuning' && !j.has_tuning_suggestion) return false;
    if (tuningVal === 'no_tuning' && j.has_tuning_suggestion) return false;
    if (statusVal === 'failed' && j.state !== 'failed' && j.state !== 'cancelled') return false;
    if (statusVal !== 'all' && statusVal !== 'failed' && j.state !== statusVal) return false;
    if (familyVal && (j.alert_family || 'Other') !== familyVal) return false;
    return true;
  });
  const visibleSet = new Set(visibleJobs.map(j => j.id));
  for (const id of Array.from(selectedHistoryIds)) {
    if (!visibleSet.has(id)) selectedHistoryIds.delete(id);
  }
  byId('historySelectAll').checked = visibleJobs.length > 0 && visibleJobs.every(j => selectedHistoryIds.has(j.id));
  syncHistoryBatchButtons();

  if (!visibleJobs.length) {
    list.innerHTML = '<span class="muted">No matching investigations.</span>';
    return;
  }
  list.innerHTML = visibleJobs.map(j =>
    '<div class="history-item' + (j.id === jobId ? ' active' : '') + '" data-id="' + escapeHtml(j.id) + '">' +
    '<span style="display:flex;align-items:flex-start;gap:.45rem">' +
    '<input type="checkbox" class="history-check" data-id="' + escapeHtml(j.id) + '"' + (selectedHistoryIds.has(j.id) ? ' checked' : '') + ' style="margin-top:.2rem">' +
    '<span><strong>' + (j.auto_triaged ? '[AUTO] ' : '') + (j.archived ? '[ARCHIVED] ' : '') + (j.demo ? '[DEMO] ' : '') + escapeHtml(j.label || j.type) + '</strong><br><span class="muted">' + escapeHtml(j.alert_family || j.type) + ' · ' + escapeHtml(j.model) + ' · ' + escapeHtml(j.elapsed_seconds) + 's</span></span>' +
    '</span>' +
    '<span class="history-actions">' +
    '<span class="pill viewing">VIEWING</span>' +
    (j.has_tuning_suggestion ? '<span class="pill tuning">TUNING</span>' : '') +
    '<span class="pill ' + escapeHtml(j.state) + '">' + escapeHtml(j.state) + '</span>' +
    '<button class="secondary xs archive-run" type="button" data-id="' + escapeHtml(j.id) + '" data-archived="' + (j.archived ? '1' : '0') + '">' + (j.archived ? 'Unarchive' : 'Archive') + '</button>' +
    (j.state === 'running' ? '' : '<button class="danger xs delete-run" type="button" data-id="' + escapeHtml(j.id) + '">Delete</button>') +
    '</span></div>'
  ).join('');
  list.querySelectorAll('.history-check').forEach(cb => {
    cb.onclick = event => {
      event.stopPropagation();
      const id = cb.dataset.id;
      if (cb.checked) selectedHistoryIds.add(id); else selectedHistoryIds.delete(id);
      byId('historySelectAll').checked = visibleJobs.length > 0 && visibleJobs.every(j => selectedHistoryIds.has(j.id));
      syncHistoryBatchButtons();
    };
  });
  list.querySelectorAll('.history-item').forEach(el => {
    el.onclick = async () => {
      const id = el.dataset.id;
      jobId = id;
      consoleOriginTab = 'history';
      list.querySelectorAll('.history-item').forEach(n => n.classList.toggle('active', n === el));
      const r = await fetch('/api/submissions/' + id);
      if (!r.ok) return;
      const d = await r.json();
      closeStream();
      clearTerminal();
      renderStatus(d);
      if (d.submission && d.submission.type === 'cve_hunt' && d.submission.result) {
        renderCveResult(d.submission.result);
      }
      if (d.state === 'running') connectStream(id);
    };
  });
  list.querySelectorAll('.archive-run').forEach(button => {
    button.onclick = async event => {
      event.stopPropagation();
      const id = button.dataset.id;
      const currentlyArchived = button.dataset.archived === '1';
      const res = await fetch('/api/submissions/' + id + '/archive', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({archived: !currentlyArchived}),
      });
      if (!res.ok) { const d = await res.json().catch(() => ({})); alert(d.error || 'Unable to update archive state'); return; }
      await loadHistory();
    };
  });
  list.querySelectorAll('.delete-run').forEach(button => {
    button.onclick = async event => {
      event.stopPropagation();
      const id = button.dataset.id;
      if (!confirm('Delete this saved Recent Run? This cannot be undone.')) return;
      const res = await fetch('/api/submissions/' + id, {method: 'DELETE'});
      const data = await res.json();
      if (!res.ok) { alert(data.error || 'Unable to delete saved run'); return; }
      if (jobId === id) {
        closeStream(); jobId = null; clearTerminal();
        byId('assessmentCard').style.display = 'none';
        byId('result').textContent = 'No active job.';
        barEl.style.width = '0%'; barEl.textContent = ''; barEl.className = '';
        statePill.textContent = 'IDLE'; statePill.className = 'pill review';
        cancelBtn.hidden = true; liveDot.className = 'dot';
        stopElapsedTicker(0);
        stageEl.textContent = 'Ready — stage an investigation on the left.';
      }
      await loadHistory();
    };
  });
}
byId('refreshHistory').onclick = loadHistory;
byId('historyWorkflowFilter').onchange = loadHistory;
byId('historyFilter').onchange = loadHistory;
byId('historyArchiveFilter').onchange = loadHistory;
byId('historyTuningFilter').onchange = loadHistory;
byId('historyStatusFilter').onchange = loadHistory;
byId('historyFamilyFilter').onchange = loadHistory;
byId('historySelectAll').onchange = () => {
  const checked = byId('historySelectAll').checked;
  document.querySelectorAll('.history-check').forEach(cb => {
    cb.checked = checked;
    if (checked) selectedHistoryIds.add(cb.dataset.id); else selectedHistoryIds.delete(cb.dataset.id);
  });
  syncHistoryBatchButtons();
};
async function runBatchHistoryAction(action) {
  const ids = Array.from(selectedHistoryIds);
  if (!ids.length) return;
  if (action === 'delete' && !confirm('Delete ' + ids.length + ' selected run(s)? This cannot be undone.')) return;
  const res = await fetch('/api/submissions/batch', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({ids, action}),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) { alert(data.error || 'Batch action failed'); return; }
  if (action === 'delete' && jobId && ids.includes(jobId)) {
    closeStream(); jobId = null; clearTerminal();
    byId('assessmentCard').style.display = 'none';
    byId('result').textContent = 'No active job.';
  }
  selectedHistoryIds.clear();
  await loadHistory();
}
byId('batchArchiveBtn').onclick = () => runBatchHistoryAction('archive');
byId('batchUnarchiveBtn').onclick = () => runBatchHistoryAction('unarchive');
byId('batchDeleteBtn').onclick = () => runBatchHistoryAction('delete');

function renderAutoTriage(at) {
  if (!at) return;
  byId('autoTriageToggle').checked = !!at.enabled;
  byId('autoTriageInterval').value = String(at.interval_seconds || 300);
  byId('autoTriageUrgency').value = String(at.min_urgency || 'medium');
  byId('autoTriageMaxHr').value = String(at.max_per_hour || 10);
  byId('autoTriageHeaderPill').hidden = !at.enabled;
  const runsTxt = at.enabled ? (' · ' + (at.runs_last_hour || 0) + '/' + (at.max_per_hour || 10) + ' this hr') : '';
  byId('autoTriageStatusText').textContent = (at.last_note || (at.enabled ? 'Enabled' : 'Off')) + runsTxt;
}

async function loadAutoTriage() {
  const res = await fetch('/api/auto-triage');
  if (res.ok) renderAutoTriage(await res.json());
}

async function saveAutoTriage() {
  const maxHr = parseInt(byId('autoTriageMaxHr').value, 10);
  const res = await fetch('/api/auto-triage', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({
      enabled: byId('autoTriageToggle').checked,
      interval_seconds: parseInt(byId('autoTriageInterval').value, 10) || 300,
      min_urgency: byId('autoTriageUrgency').value || 'medium',
      max_per_hour: Number.isFinite(maxHr) ? maxHr : 10,
      model: byId('modelSelect').value || 'gemini-4-neon',
    }),
  });
  if (res.ok) renderAutoTriage(await res.json());
  else {
    const err = await res.json().catch(() => ({}));
    alert(err.error || 'Failed to update Auto-Triage settings');
    await loadAutoTriage();
  }
}

byId('autoTriageToggle').onchange = saveAutoTriage;
byId('autoTriageInterval').onchange = saveAutoTriage;
byId('autoTriageUrgency').onchange = saveAutoTriage;
byId('autoTriageMaxHr').onchange = saveAutoTriage;
loadAutoTriage();
setInterval(() => { if (byId('autoTriageToggle').checked) loadAutoTriage(); }, 15000);

function pickPreferredModel(models, targetToken, avoidTools, fallbackId) {
  const list = models || [];
  const norm = s => String(s || '').toLowerCase();
  const isToolModel = m => {
    const id = norm(m.id);
    const label = norm(m.label);
    return id.includes('withtools') || id.includes('with-tools') || id.includes('with_tools')
      || label.includes('with tools') || label.includes('withtools') || label.includes('with tool');
  };
  const exact = list.find(m => norm(m.id) === norm(targetToken));
  if (exact && (!avoidTools || !isToolModel(exact))) return exact.id;
  const match = list.find(m => norm(m.id).includes(norm(targetToken)) && (!avoidTools || !isToolModel(m)));
  if (match) return match.id;
  const labelMatch = list.find(m => norm(m.label).includes(norm(targetToken)) && (!avoidTools || !isToolModel(m)));
  if (labelMatch) return labelMatch.id;
  return fallbackId;
}

function applyHealth(h) {
  const sel = byId('modelSelect');
  if (sel && h.models && sel.options.length === 0) {
    const defaultReasoning = pickPreferredModel(h.models, 'gemini-4-neon', true, '')
      || pickPreferredModel(h.models, 'neon', true, '')
      || h.default_model;
    sel.innerHTML = (h.models || []).map(m => '<option value="' + m.id + '"' + (m.id === defaultReasoning ? ' selected' : '') + '>' + m.label + '</option>').join('');
    if (defaultReasoning) sel.value = defaultReasoning;
  }
  const cSel = byId('conclusionModelSelect');
  if (cSel && h.models && cSel.options.length <= 1) {
    const defaultConclusion = pickPreferredModel(h.models, 'hydrogen', true, '');
    cSel.innerHTML = '<option value=""' + (!defaultConclusion ? ' selected' : '') + '>Same as reasoning</option>' +
      (h.models || []).map(m => '<option value="' + m.id + '"' + (m.id === defaultConclusion ? ' selected' : '') + '>' + m.label + '</option>').join('');
  }
  const envSel = byId('envSelect');
  const current = (h.environment && h.environment.id) || '';
  if (envSel) {
    const targets = (h.environments || []).filter(e => e.id !== 'local');
    envSel.innerHTML = targets.map(e =>
      '<option value="' + e.id + '"' + (e.id === current ? ' selected' : '') + '>' + escapeHtml(e.label || e.display_name || e.id) + '</option>'
    ).join('');
  }
  const br = byId('badgeRuntime');
  const envName = (h.environment && h.environment.display_name) || 'Splunk';
  const connected = !!(h.environment && h.environment.splunk_connected);
  if (h.live_execution_ready) {
    br.textContent = connected ? (envName + ' Ready') : 'Local (Offline)';
    br.className = 'badge ok';
  } else {
    br.textContent = 'Credentials Needed';
    br.className = 'badge warn';
  }
  const hint = byId('notableHint');
  if (hint) {
    hint.textContent = connected
      ? ('Load recent New / In Progress Incident Review notables from ' + envName + ' (cached 30s).')
      : 'Select Splunk R or Splunk D in Target, then click Load notables.';
  }
  const loadBtn = byId('loadNotables');
  const refreshBtn = byId('refreshNotables');
  if (loadBtn) loadBtn.disabled = !connected;
  if (refreshBtn) refreshBtn.disabled = !connected;
  const box = byId('envNotice');
  if (h.notes && h.notes.length) {
    box.style.display = 'block';
    const label = h.notes.length === 1 ? '1 setup notice' : (h.notes.length + ' setup notices');
    box.innerHTML = '<summary>' + label + ' — click for details</summary><ul>' + h.notes.map(n => '<li>' + escapeHtml(n) + '</li>').join('') + '</ul>';
  } else {
    box.style.display = 'none';
    box.open = false;
    box.innerHTML = '';
  }
}

async function initHealth() {
  try {
    const res = await fetch('/api/health');
    const h = await res.json();
    currentSplunkUser = String(h.splunk_username || '').trim();
    const sel = byId('modelSelect');
    sel.innerHTML = (h.models || []).map(m => '<option value="' + m.id + '"' + (m.id === h.default_model ? ' selected' : '') + '>' + m.label + '</option>').join('');
    byId('modelConfigSummary').textContent = (sel.selectedOptions[0] ? sel.selectedOptions[0].textContent : h.default_model) + ' · ' + byId('thinkingEffort').value;
    applyHealth(h);
    loadSplunkOwners(false);
  } catch (_) {}
}
byId('envSelect').onchange = async () => {
  const id = byId('envSelect').value;
  try {
    const res = await fetch('/api/environment', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({environment: id})
    });
    const data = await res.json();
    if (!res.ok) {
      alert(data.error || 'Unable to switch environment');
      await initHealth();
      return;
    }
    applyHealth(data);
    await loadHistory();
  } catch (err) {
    alert('Unable to switch environment');
  }
};
initHealth();
loadHistory();
// --- Notable Assignment & Guarded Rule Search/Drilldown Editor ---
let loadedRuleDef = null;
let lastRuleDiffHasChanges = false;

function autoSizeSplArea(el) {
  if (!el) return;
  el.style.height = 'auto';
  const maxPx = 420;
  el.style.height = Math.min(Math.max(el.scrollHeight + 4, 72), maxPx) + 'px';
}

function formatSplPretty(spl) {
  const src = String(spl || '').trim();
  if (!src) return '';
  let out = '';
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  for (let i = 0; i < src.length; i++) {
    const ch = src[i];
    if (escaped) {
      out += ch;
      escaped = false;
      continue;
    }
    if (ch === '\\') {
      out += ch;
      escaped = true;
      continue;
    }
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle) inDouble = !inDouble;
    if (ch === '|' && !inSingle && !inDouble) {
      out = out.replace(/[ \t]+$/, '');
      if (out.length && !out.endsWith('\n')) out += '\n';
      out += '| ';
      while (i + 1 < src.length && (src[i + 1] === ' ' || src[i + 1] === '\t')) i++;
      continue;
    }
    out += ch;
  }
  return out;
}

function setStatusMsg(el, text, kind) {
  if (!el) return;
  el.textContent = text || '';
  el.className = 'status-msg' + (kind ? ' ' + kind : '');
}

function renderDiffHtml(changes) {
  if (!changes || !changes.length) {
    return '<div class="muted" style="padding:.4rem 0">No differences detected between live Splunk rule and proposed SPL.</div>';
  }
  return changes.map(ch => {
    const lines = (ch.diff || []).map(line => {
      let cls = 'diff-ctx';
      if (line.startsWith('+++') || line.startsWith('---') || line.startsWith('@@')) cls = 'diff-hunk';
      else if (line.startsWith('+')) cls = 'diff-add';
      else if (line.startsWith('-')) cls = 'diff-del';
      return '<div class="diff-line ' + cls + '">' + escapeHtml(line) + '</div>';
    }).join('');
    return '<div style="margin-top:.4rem"><div class="muted" style="font-size:.76rem;font-weight:600">' +
      escapeHtml(ch.label || ch.field) + ' <code>(' + escapeHtml(ch.field) + ')</code></div>' +
      '<div class="diff-view">' + lines + '</div></div>';
  }).join('');
}

function resetRuleApproval() {
  lastRuleDiffHasChanges = false;
  byId('ruleApproveCheckbox').checked = false;
  byId('applyRuleUpdateBtn').disabled = true;
  byId('splModalApproveCheckbox').checked = false;
  byId('splModalApplyBtn').disabled = true;
}

function syncApprovalButtons() {
  byId('applyRuleUpdateBtn').disabled = !(lastRuleDiffHasChanges && byId('ruleApproveCheckbox').checked);
  byId('splModalApplyBtn').disabled = !(lastRuleDiffHasChanges && byId('splModalApproveCheckbox').checked);
}

async function handleAssignNotable() {
  const idx = byId('notables').value;
  const row = (idx !== '' && rows[idx]) ? rows[idx] : null;
  const eventId = row ? (row.event_id || row.eventId || '') : '';
  const owner = resolveOwnerUsername(byId('assignOwnerInput').value);
  const status = (byId('assignStatusSelect').value || '').trim();
  const comment = (byId('assignCommentInput').value || '').trim();
  const statusEl = byId('assignNotableStatus');
  if (!eventId) { setStatusMsg(statusEl, 'Select a notable first.', 'err'); return; }
  if (!owner) { setStatusMsg(statusEl, 'Enter a username (or "unassigned").', 'err'); return; }
  byId('assignNotableBtn').disabled = true;
  setStatusMsg(statusEl, 'Assigning...', '');
  try {
    const res = await fetch('/api/notables/assign', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({event_id: eventId, owner, status, comment}),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Assignment failed');
    row.owner = owner;
    byId('notableCurrentOwner').textContent = 'Current owner: ' + owner;
    byId('notableDetails').textContent = JSON.stringify(row, null, 2);
    setStatusMsg(statusEl, 'Assigned to ' + owner + '.', 'ok');
  } catch (err) {
    setStatusMsg(statusEl, friendlyFetchError(err, 'Assignment failed'), 'err');
  } finally {
    byId('assignNotableBtn').disabled = false;
  }
}

async function loadRuleDefinition(explicitName) {
  const name = String(explicitName || byId('ruleNameInput').value || '').trim();
  const statusEl = byId('ruleEditorStatus');
  if (!name) { setStatusMsg(statusEl, 'Enter a correlation search name first.', 'err'); return false; }
  byId('ruleNameInput').value = name;
  byId('loadRuleBtn').disabled = true;
  setStatusMsg(statusEl, 'Loading...', '');
  resetRuleApproval();
  byId('ruleDiffContainer').hidden = true;
  byId('ruleApprovalBar').hidden = true;
  byId('splModalDiffContainer').hidden = true;
  byId('tuneBanner').hidden = true;
  try {
    const res = await fetch('/api/rules/definition?name=' + encodeURIComponent(name));
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Failed to load rule definition');
    loadedRuleDef = data;
    const metaText = data.owner + ' / ' + data.app + ' / ' + data.title;
    byId('ruleEditorMeta').textContent = metaText;
    byId('ruleEditorPath').textContent = data.app + ' · ' + data.title + (data.updated ? ' · Updated ' + data.updated : '');
    byId('ruleDrilldownModeLabel').textContent = '';
    byId('splModalDdMode').textContent = '';
    byId('splModalMeta').textContent = metaText;
    const origSearch = data.search || '';
    const origDd = data.effective_drilldown_search || '';
    byId('ruleSearchOrig').value = origSearch;
    byId('ruleDrilldownOrig').value = origDd;
    byId('ruleSearchEdit').value = '';
    byId('ruleDrilldownEdit').value = '';
    byId('ruleSearchEdit').placeholder = 'No tuning suggested.';
    byId('ruleDrilldownEdit').placeholder = 'No tuning suggested.';
    byId('splModalSearchEdit').value = '';
    byId('splModalDrilldownEdit').value = '';
    autoSizeSplArea(byId('ruleSearchOrig'));
    autoSizeSplArea(byId('ruleDrilldownOrig'));
    autoSizeSplArea(byId('ruleSearchEdit'));
    autoSizeSplArea(byId('ruleDrilldownEdit'));
    byId('previewRuleDiffBtn').disabled = false;
    byId('suggestTuneBtn').disabled = false;
    setStatusMsg(statusEl, 'Loaded.', 'ok');
    return true;
  } catch (err) {
    loadedRuleDef = null;
    byId('previewRuleDiffBtn').disabled = true;
    byId('suggestTuneBtn').disabled = true;
    setStatusMsg(statusEl, friendlyFetchError(err, 'Failed to load rule definition'), 'err');
    return false;
  } finally {
    byId('loadRuleBtn').disabled = false;
  }
}

const tuneResultsByKey = {};
function _tuneKeyFor(ruleName, assessment) {
  const a = assessment || {};
  return String(ruleName || '').trim() + '||' + String(a.tuning_recommendation || '').trim();
}
function _applyTuneResult(data) {
  const banner = byId('tuneBanner');
  const pill = byId('tuneTargetPill');
  const rationaleEl = byId('tuneRationaleText');
  const statusEl = byId('ruleEditorStatus');
  const target = String(data.target || 'none').toLowerCase();
  const labels = {
    correlation: 'CORRELATION SEARCH',
    drilldown: 'DRILLDOWN SEARCH',
    both: 'BOTH SEARCHES',
    none: 'NO TUNING SUGGESTED',
  };
  pill.textContent = labels[target] || 'NO TUNING SUGGESTED';
  pill.className = 'tune-pill ' + (labels[target] ? target : 'none');
  rationaleEl.textContent = data.rationale || (target === 'none' ? 'No tuning suggested.' : '');
  banner.hidden = false;
  const nextSearch = (target === 'correlation' || target === 'both') ? (data.proposed_search || '') : '';
  const nextDd = (target === 'drilldown' || target === 'both') ? (data.proposed_drilldown || '') : '';
  byId('ruleSearchEdit').value = nextSearch;
  byId('ruleDrilldownEdit').value = nextDd;
  byId('ruleSearchEdit').placeholder = nextSearch ? '' : (target === 'drilldown' ? 'No tuning suggested for correlation search.' : 'No tuning suggested.');
  byId('ruleDrilldownEdit').placeholder = nextDd ? '' : (target === 'correlation' ? 'No tuning suggested for drilldown search.' : 'No tuning suggested.');
  byId('splModalSearchEdit').value = nextSearch;
  byId('splModalDrilldownEdit').value = nextDd;
  autoSizeSplArea(byId('ruleSearchEdit'));
  autoSizeSplArea(byId('ruleDrilldownEdit'));
  if (target !== 'none') {
    setStatusMsg(statusEl, 'Suggestion ready.', 'ok');
    return true;
  }
  resetRuleApproval();
  byId('ruleDiffContainer').hidden = true;
  byId('ruleApprovalBar').hidden = true;
  if (data.source === 'error' || data.source === 'offline') {
    setStatusMsg(statusEl, data.rationale || 'Could not generate tuning suggestion.', 'err');
  } else {
    setStatusMsg(statusEl, 'No tuning suggested.', '');
  }
  return false;
}

async function suggestRuleTune() {
  const statusEl = byId('ruleEditorStatus');
  if (!loadedRuleDef) {
    const ok = await loadRuleDefinition();
    if (!ok) return;
  }
  const assessment = (lastAssessmentContext && lastAssessmentContext.assessment) || {};
  const banner = byId('tuneBanner');
  byId('suggestTuneBtn').disabled = true;
  banner.hidden = true;
  byId('ruleDiffContainer').hidden = true;
  byId('ruleApprovalBar').hidden = true;
  const tuneStartedAt = Date.now();
  setStatusMsg(statusEl, 'Generating tuning suggestion... (0s)', '');
  const tuneTimer = setInterval(() => {
    const secs = Math.round((Date.now() - tuneStartedAt) / 1000);
    setStatusMsg(statusEl, `Generating tuning suggestion... (${secs}s)`, '');
  }, 1000);
  try {
    const res = await fetch('/api/rules/suggest-tune', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({
        search_name: loadedRuleDef.title,
        current_search: loadedRuleDef.search || '',
        current_drilldown: loadedRuleDef.effective_drilldown_search || '',
        tuning_recommendation: assessment.tuning_recommendation || '',
        verdict: assessment.verdict || '',
        verdict_summary: assessment.verdict_summary || '',
        closure_note: assessment.closure_note || '',
        model: byId('modelSelect') ? byId('modelSelect').value : '',
      }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Failed to generate tuning suggestion');
    if (data.source !== 'error') {
      tuneResultsByKey[_tuneKeyFor(loadedRuleDef.title, assessment)] = data;
    }
    const hasEdit = _applyTuneResult(data);
    if (hasEdit) {
      await previewRuleDiff(false);
    }
  } catch (err) {
    setStatusMsg(statusEl, friendlyFetchError(err, 'Failed to generate tuning suggestion'), 'err');
  } finally {
    clearInterval(tuneTimer);
    byId('suggestTuneBtn').disabled = false;
  }
}

async function previewRuleDiff(fromModal) {
  const statusEl = fromModal ? byId('splModalStatus') : byId('ruleEditorStatus');
  if (!loadedRuleDef) { setStatusMsg(statusEl, 'Load a rule first.', 'err'); return; }
  const rawSearch = fromModal ? byId('splModalSearchEdit').value : byId('ruleSearchEdit').value;
  const rawDd = fromModal ? byId('splModalDrilldownEdit').value : byId('ruleDrilldownEdit').value;
  const proposedSearch = rawSearch.trim() ? rawSearch : (loadedRuleDef.search || '');
  const proposedDd = rawDd.trim() ? rawDd : (loadedRuleDef.effective_drilldown_search || '');
  byId('ruleSearchEdit').value = rawSearch;
  byId('ruleDrilldownEdit').value = rawDd;
  byId('splModalSearchEdit').value = rawSearch;
  byId('splModalDrilldownEdit').value = rawDd;
  setStatusMsg(statusEl, 'Checking changes...', '');
  resetRuleApproval();
  try {
    const res = await fetch('/api/rules/diff', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({
        search_name: loadedRuleDef.title,
        app: loadedRuleDef.app,
        owner: loadedRuleDef.owner,
        proposed_search: proposedSearch,
        proposed_drilldown: proposedDd,
        current: loadedRuleDef,
      }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Failed to compute diff');
    const html = renderDiffHtml(data.changes || []);
    byId('ruleDiffBody').innerHTML = html;
    byId('splModalDiffBody').innerHTML = html;
    byId('ruleDiffContainer').hidden = false;
    byId('splModalDiffContainer').hidden = false;
    lastRuleDiffHasChanges = Boolean(data.has_changes);
    byId('ruleApprovalBar').hidden = !data.has_changes;
    syncApprovalButtons();
    setStatusMsg(
      statusEl,
      data.has_changes ? 'Diff ready. Check approval box to enable Apply.' : 'No changes detected.',
      data.has_changes ? '' : 'ok'
    );
  } catch (err) {
    setStatusMsg(statusEl, friendlyFetchError(err, 'Failed to compute diff'), 'err');
  }
}

async function applyRuleUpdate(fromModal) {
  const statusEl = fromModal ? byId('splModalStatus') : byId('ruleEditorStatus');
  const approved = fromModal ? byId('splModalApproveCheckbox').checked : byId('ruleApproveCheckbox').checked;
  if (!loadedRuleDef || !approved || !lastRuleDiffHasChanges) {
    setStatusMsg(statusEl, 'Review the diff and check the approval box first.', 'err');
    return;
  }
  const rawSearch = byId('ruleSearchEdit').value;
  const rawDd = byId('ruleDrilldownEdit').value;
  const proposedSearch = rawSearch.trim() ? rawSearch : (loadedRuleDef.search || '');
  const proposedDd = rawDd.trim() ? rawDd : (loadedRuleDef.effective_drilldown_search || '');
  byId('applyRuleUpdateBtn').disabled = true;
  byId('splModalApplyBtn').disabled = true;
  setStatusMsg(statusEl, 'Applying...', '');
  try {
    const res = await fetch('/api/rules/update', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({
        search_name: loadedRuleDef.title,
        app: loadedRuleDef.app,
        owner: loadedRuleDef.owner,
        proposed_search: proposedSearch,
        proposed_drilldown: proposedDd,
        approved: true,
      }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Failed to update rule');
    loadedRuleDef.search = proposedSearch;
    loadedRuleDef.effective_drilldown_search = proposedDd;
    byId('ruleSearchOrig').value = proposedSearch;
    byId('ruleDrilldownOrig').value = proposedDd;
    autoSizeSplArea(byId('ruleSearchOrig'));
    autoSizeSplArea(byId('ruleDrilldownOrig'));
    resetRuleApproval();
    byId('ruleApprovalBar').hidden = true;
    setStatusMsg(statusEl, 'Saved.', 'ok');
    setStatusMsg(byId('ruleEditorStatus'), 'Saved.', 'ok');
  } catch (err) {
    setStatusMsg(statusEl, friendlyFetchError(err, 'Failed to update rule'), 'err');
    syncApprovalButtons();
  }
}

function openSplExpandModal() {
  byId('splModalSearchEdit').value = byId('ruleSearchEdit').value;
  byId('splModalDrilldownEdit').value = byId('ruleDrilldownEdit').value;
  byId('splModalStatus').textContent = '';
  byId('splModalTitle').textContent = loadedRuleDef ? ('Expanded SPL Editor — ' + loadedRuleDef.title) : 'Expanded Rule SPL Editor';
  byId('splExpandModal').hidden = false;
}

function closeSplExpandModal() {
  if (byId('splExpandModal').hidden) return;
  byId('ruleSearchEdit').value = byId('splModalSearchEdit').value;
  byId('ruleDrilldownEdit').value = byId('splModalDrilldownEdit').value;
  autoSizeSplArea(byId('ruleSearchEdit'));
  autoSizeSplArea(byId('ruleDrilldownEdit'));
  byId('splExpandModal').hidden = true;
}

byId('assignNotableBtn').onclick = handleAssignNotable;
byId('openRuleFromNotableBtn').onclick = () => {
  const idx = byId('notables').value;
  const row = (idx !== '' && rows[idx]) ? rows[idx] : null;
  const ruleName = row ? (row.search_name || row.rule_name || row.rule_title || '') : '';
  if (typeof setWorkspaceTab === 'function') setWorkspaceTab('rule');
  byId('ruleEditorCard').open = true;
  if (ruleName) {
    byId('ruleNameInput').value = ruleName;
    loadRuleDefinition(ruleName);
  }
};
byId('loadRuleBtn').onclick = () => loadRuleDefinition();
byId('suggestTuneBtn').onclick = () => suggestRuleTune();
byId('copySearchFromOrigBtn').onclick = () => {
  byId('ruleSearchEdit').value = byId('ruleSearchOrig').value;
  autoSizeSplArea(byId('ruleSearchEdit'));
  resetRuleApproval();
};
byId('copyDdFromOrigBtn').onclick = () => {
  byId('ruleDrilldownEdit').value = byId('ruleDrilldownOrig').value;
  autoSizeSplArea(byId('ruleDrilldownEdit'));
  resetRuleApproval();
};
byId('previewRuleDiffBtn').onclick = () => previewRuleDiff(false);
byId('applyRuleUpdateBtn').onclick = () => applyRuleUpdate(false);
byId('ruleApproveCheckbox').onchange = syncApprovalButtons;
byId('formatRuleSplBtn').onclick = () => {
  byId('ruleSearchEdit').value = formatSplPretty(byId('ruleSearchEdit').value);
  byId('ruleDrilldownEdit').value = formatSplPretty(byId('ruleDrilldownEdit').value);
  autoSizeSplArea(byId('ruleSearchEdit'));
  autoSizeSplArea(byId('ruleDrilldownEdit'));
};
byId('expandRuleModalBtn').onclick = openSplExpandModal;
byId('splModalCloseBtn').onclick = closeSplExpandModal;
byId('splModalFormatBtn').onclick = () => {
  byId('splModalSearchEdit').value = formatSplPretty(byId('splModalSearchEdit').value);
  byId('splModalDrilldownEdit').value = formatSplPretty(byId('splModalDrilldownEdit').value);
};
byId('splModalDiffBtn').onclick = () => previewRuleDiff(true);
byId('splModalApplyBtn').onclick = () => applyRuleUpdate(true);
byId('splModalApproveCheckbox').onchange = syncApprovalButtons;
byId('splExpandModal').onclick = ev => { if (ev.target === byId('splExpandModal')) closeSplExpandModal(); };
document.addEventListener('keydown', ev => {
  if (ev.key === 'Escape') {
    closeSplZoomModal();
    closeSplExpandModal();
    closeEditNotableModal();
  }
});
['ruleSearchEdit', 'ruleDrilldownEdit'].forEach(id => {
  byId(id).addEventListener('input', () => {
    autoSizeSplArea(byId(id));
    resetRuleApproval();
  });
});
['splModalSearchEdit', 'splModalDrilldownEdit'].forEach(id => {
  byId(id).addEventListener('input', resetRuleApproval);
});

// --- Edit / Close Notable Modal (mirrors Splunk ES Edit Events) ---
let currentSplunkUser = '';
let splunkOwners = [];
let splunkOwnerLabelToUser = {};
let splunkOwnerUserToLabel = {};

function _rebuildOwnerLookups(list) {
  splunkOwners = Array.isArray(list) ? list : [];
  splunkOwnerLabelToUser = {};
  splunkOwnerUserToLabel = {};
  const dl = byId('splunkOwnersList');
  const opts = ['<option value="unassigned">unassigned</option>'];
  splunkOwners.forEach(u => {
    const uname = String(u.username || '').trim();
    const rname = String(u.realname || '').trim();
    const label = String(u.label || uname).trim();
    if (!uname) return;
    splunkOwnerLabelToUser[label.toLowerCase()] = uname;
    if (rname) splunkOwnerLabelToUser[rname.toLowerCase()] = uname;
    splunkOwnerLabelToUser[uname.toLowerCase()] = uname;
    splunkOwnerUserToLabel[uname.toLowerCase()] = label;
    opts.push('<option value="' + escapeHtml(label) + '"></option>');
  });
  if (dl) dl.innerHTML = opts.join('');
}

let defaultOwnerTarget = 'justin swinney';

function ownerDisplayForUsername(username) {
  const key = String(username || '').trim().toLowerCase();
  if (!key) return '';
  if (splunkOwnerUserToLabel[key]) return splunkOwnerUserToLabel[key];
  // Match against realname or label too (e.g. "justin swinney")
  const hit = splunkOwners.find(u =>
    String(u.realname || '').trim().toLowerCase() === key ||
    String(u.label || '').trim().toLowerCase() === key
  );
  if (hit) return String(hit.label || hit.username).trim();
  return String(username || '').trim();
}

function defaultOwnerDisplayValue() {
  return ownerDisplayForUsername(defaultOwnerTarget || 'justin swinney');
}

function resolveOwnerUsername(raw) {
  const text = String(raw || '').trim();
  if (!text) return '';
  const lower = text.toLowerCase();
  if (lower === 'unassigned') return 'unassigned';
  if (splunkOwnerLabelToUser[lower]) return splunkOwnerLabelToUser[lower];
  const m = text.match(/\(([^()]+)\)\s*$/);
  if (m) return m[1].trim();
  return text;
}

async function loadSplunkOwners(force) {
  try {
    const res = await fetch('/api/splunk/owners' + (force ? '?refresh=1' : ''));
    if (!res.ok) return;
    const data = await res.json();
    if (data.default_owner) defaultOwnerTarget = String(data.default_owner).trim();
    _rebuildOwnerLookups(data.owners || []);
    if (byId('assignOwnerInput')) {
      const cur = byId('assignOwnerInput').value.trim();
      if (!cur || cur.toLowerCase() === 'socjs') {
        byId('assignOwnerInput').value = defaultOwnerDisplayValue();
      }
    }
  } catch (_) {}
}

let lastAssessmentContext = {notable: null, assessment: null, closureNote: ''};
let activeEditNotable = null;

const STATUS_TO_CODE = {
  'new': '1', 'in progress': '2', 'pending': '3', 'resolved': '4', 'closed': '5',
  '1': '1', '2': '2', '3': '3', '4': '4', '5': '5',
};
const DISP_TO_CODE = {
  'true positive - suspicious activity': 'disposition:1',
  'benign positive - suspicious but expected': 'disposition:2',
  'false positive - incorrect analytic logic': 'disposition:3',
  'false positive - inaccurate data': 'disposition:4',
  'other': 'disposition:5',
  'undetermined': 'disposition:6',
};

function openEditNotableModal(notableRow, assessment, closureNote) {
  if (!notableRow) return;
  const eventId = notableRow.event_id || notableRow.eventId || '';
  if (!eventId) return;
  activeEditNotable = {row: notableRow, eventId, closureNote: String(closureNote || '').trim()};
  const title = notableRow._display_title || notableRow.search_name || notableRow.rule_title || eventId;
  byId('editNotableBanner').textContent = '1 event(s) selected — ' + title;
  const recStatus = String((assessment && assessment.recommended_status) || notableRow.status_label || notableRow.status || '2').trim().toLowerCase();
  byId('editNotableStatus').value = STATUS_TO_CODE[recStatus] || '2';
  const curUrg = String(notableRow.urgency || 'medium').trim().toLowerCase();
  byId('editNotableUrgency').value = ['informational','low','medium','high','critical'].includes(curUrg) ? curUrg : 'medium';
  const rawCurOwner = String(notableRow.owner || '').trim();
  byId('editNotableOwner').value = (rawCurOwner && rawCurOwner.toLowerCase() !== 'unassigned')
    ? ownerDisplayForUsername(rawCurOwner)
    : defaultOwnerDisplayValue();
  if (!splunkOwners.length) loadSplunkOwners(false);
  const recDisp = String((assessment && assessment.recommended_disposition) || notableRow.disposition_label || 'undetermined').trim().toLowerCase();
  byId('editNotableDisposition').value = recDisp.startsWith('disposition:') ? recDisp : (DISP_TO_CODE[recDisp] || 'disposition:6');
  byId('editNotableComment').value = activeEditNotable.closureNote;
  byId('editNotableUseGeneratedBtn').disabled = !activeEditNotable.closureNote;
  setStatusMsg(byId('editNotableSaveStatus'), '', '');
  byId('editNotableModal').hidden = false;
}

function closeEditNotableModal() {
  byId('editNotableModal').hidden = true;
}

async function saveEditNotableModal() {
  if (!activeEditNotable || !activeEditNotable.eventId) return;
  const statusEl = byId('editNotableSaveStatus');
  const payload = {
    event_id: activeEditNotable.eventId,
    status: byId('editNotableStatus').value,
    urgency: byId('editNotableUrgency').value,
    owner: resolveOwnerUsername(byId('editNotableOwner').value),
    disposition: byId('editNotableDisposition').value,
    comment: byId('editNotableComment').value.trim(),
  };
  byId('editNotableSaveBtn').disabled = true;
  setStatusMsg(statusEl, 'Saving...', '');
  try {
    const res = await fetch('/api/notables/update', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify(payload),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Failed to update notable');
    const row = activeEditNotable.row;
    const statusLabel = byId('editNotableStatus').selectedOptions[0].textContent;
    const dispLabel = byId('editNotableDisposition').selectedOptions[0].textContent;
    row.status = payload.status;
    row.status_label = statusLabel;
    row.urgency = payload.urgency;
    if (payload.owner) row.owner = payload.owner;
    row.disposition_label = dispLabel;
    if (payload.comment) row.comment = payload.comment;
    setStatusMsg(statusEl, 'Saved (' + statusLabel + ').', 'ok');
    if (byId('notables').value !== '' && rows[byId('notables').value]) {
      byId('notableDetails').textContent = JSON.stringify(rows[byId('notables').value], null, 2);
      byId('notableCurrentOwner').textContent = 'Current owner: ' + (row.owner || 'unassigned');
    }
  } catch (err) {
    setStatusMsg(statusEl, friendlyFetchError(err, 'Failed to update notable'), 'err');
  } finally {
    byId('editNotableSaveBtn').disabled = false;
  }
}

byId('openEditNotableBtn').onclick = () => {
  openEditNotableModal(lastAssessmentContext.notable, lastAssessmentContext.assessment, lastAssessmentContext.closureNote);
};
byId('openEditNotableFromTabBtn').onclick = () => {
  const idx = byId('notables').value;
  const row = (idx !== '' && rows[idx]) ? rows[idx] : null;
  if (!row) return;
  const sameNotable = lastAssessmentContext.notable &&
    (lastAssessmentContext.notable.event_id || lastAssessmentContext.notable.eventId) === (row.event_id || row.eventId);
  openEditNotableModal(
    row,
    sameNotable ? lastAssessmentContext.assessment : null,
    sameNotable ? lastAssessmentContext.closureNote : ''
  );
};
byId('editNotableAssignMeBtn').onclick = () => {
  byId('editNotableOwner').value = defaultOwnerDisplayValue();
};
byId('editNotableUseGeneratedBtn').onclick = () => {
  if (activeEditNotable && activeEditNotable.closureNote) {
    byId('editNotableComment').value = activeEditNotable.closureNote;
  }
};
byId('editNotableClearCommentBtn').onclick = () => {
  byId('editNotableComment').value = '';
};
byId('editNotableSaveBtn').onclick = saveEditNotableModal;
byId('editNotableCloseBtn').onclick = closeEditNotableModal;
byId('editNotableCloseTopBtn').onclick = closeEditNotableModal;
byId('editNotableModal').onclick = ev => { if (ev.target === byId('editNotableModal')) closeEditNotableModal(); };

// --- Right Workspace Tabs & Compact Model Summary ---
function setWorkspaceTab(name) {
  const panes = {
    console: byId('wsPaneConsole'),
    assessment: byId('wsPaneAssessment'),
    rule: byId('wsPaneRule'),
  };
  const tabs = {
    console: byId('wsTabConsole'),
    assessment: byId('wsTabAssessment'),
    rule: byId('wsTabRule'),
  };
  Object.keys(panes).forEach(k => {
    if (panes[k]) panes[k].hidden = (k !== name);
    if (tabs[k]) tabs[k].classList.toggle('active', k === name);
  });
}
function updateModelConfigSummary() {
  const mSel = byId('modelSelect');
  const eSel = byId('thinkingEffort');
  const modelLabel = (mSel && mSel.selectedOptions && mSel.selectedOptions[0]) ? mSel.selectedOptions[0].textContent : 'Mock';
  const effortLabel = (eSel && eSel.value) ? eSel.value : 'medium';
  if (byId('modelConfigSummary')) byId('modelConfigSummary').textContent = modelLabel + ' · ' + effortLabel;
}
byId('wsTabConsole').onclick = () => setWorkspaceTab('console');
byId('wsTabAssessment').onclick = () => setWorkspaceTab('assessment');
byId('wsTabRule').onclick = () => setWorkspaceTab('rule');
byId('jumpToRuleEditorBtn').onclick = async () => {
  setWorkspaceTab('rule');
  byId('ruleEditorCard').open = true;
  const rn = byId('ruleNameInput').value.trim();
  const assessment = (lastAssessmentContext && lastAssessmentContext.assessment) || {};
  const cacheKey = _tuneKeyFor(rn, assessment);
  const cached = rn ? tuneResultsByKey[cacheKey] : null;
  if (rn && (!loadedRuleDef || loadedRuleDef.title !== rn)) {
    const ok = await loadRuleDefinition(rn);
    if (!ok) return;
    if (cached) {
      const hasEdit = _applyTuneResult(cached);
      if (hasEdit) await previewRuleDiff(false);
    } else {
      await suggestRuleTune();
    }
  } else if (loadedRuleDef && cached) {
    if (!byId('ruleSearchEdit').value && !byId('ruleDrilldownEdit').value && byId('tuneBanner').hidden) {
      const hasEdit = _applyTuneResult(cached);
      if (hasEdit) await previewRuleDiff(false);
    }
  } else if (loadedRuleDef) {
    await suggestRuleTune();
  }
};
['modelSelect', 'thinkingEffort', 'conclusionModelSelect'].forEach(id => {
  if (byId(id)) byId(id).addEventListener('change', updateModelConfigSummary);
});

// --- Agent Chat & Active Agents ---
let activeAgentThreadId = '';

function syncAgentModelSelectors() {
  const src = byId('modelSelect');
  if (!src) return;
  ['agentChatModelSelect', 'agentWorkerModelSelect'].forEach((id, idx) => {
    const dest = byId(id);
    if (!dest) return;
    const prev = dest.value;
    dest.innerHTML = src.innerHTML;
    if (prev && Array.from(dest.options).some(o => o.value === prev)) {
      dest.value = prev;
    } else if (idx === 1 && byId('conclusionModelSelect') && byId('conclusionModelSelect').value) {
      dest.value = byId('conclusionModelSelect').value;
    } else {
      dest.value = src.value;
    }
  });
}

let agentToolSpecs = [];
const AGENT_TOOLS_STORAGE_KEY = 'splunk_soc_agent_enabled_tools_v1';

function _getEnabledAgentTools() {
  const checks = Array.from(document.querySelectorAll('#agentToolsGrid input[type="checkbox"]'));
  if (!checks.length) return null;
  return checks.filter(c => c.checked).map(c => c.dataset.toolId);
}

function _saveEnabledAgentTools(ids) {
  try { localStorage.setItem(AGENT_TOOLS_STORAGE_KEY, JSON.stringify(ids)); } catch (_) {}
  const sum = byId('agentToolsSummary');
  if (sum) sum.textContent = `Available Tools (${ids.length}/${agentToolSpecs.length} enabled)`;
}

async function loadAgentTools() {
  const grid = byId('agentToolsGrid');
  if (!grid || agentToolSpecs.length) return;
  try {
    const res = await fetch('/api/agent/tools');
    if (!res.ok) return;
    const data = await res.json();
    agentToolSpecs = data.tools || [];
    let saved = null;
    try { saved = JSON.parse(localStorage.getItem(AGENT_TOOLS_STORAGE_KEY) || 'null'); } catch (_) {}
    const enabledSet = new Set(Array.isArray(saved) ? saved : agentToolSpecs.filter(t => t.default_enabled).map(t => t.id));
    grid.innerHTML = agentToolSpecs.map(t => {
      const cat = t.category === 'write_gated' ? ' <span style="color:#fde68a">(approval)</span>' : (t.category === 'spawn' ? ' <span style="color:#7dd3fc">(spawn)</span>' : '');
      return `<label class="agent-tool-opt" title="${escHtml(t.description || '')}"><input type="checkbox" data-tool-id="${escHtml(t.id)}"${enabledSet.has(t.id) ? ' checked' : ''}><span><strong>${escHtml(t.label)}</strong>${cat}<br><span class="muted" style="font-size:.7rem">${escHtml(t.description || '')}</span></span></label>`;
    }).join('');
    grid.querySelectorAll('input[type="checkbox"]').forEach(cb => {
      cb.onchange = () => _saveEnabledAgentTools(_getEnabledAgentTools() || []);
    });
    _saveEnabledAgentTools(_getEnabledAgentTools() || []);
  } catch (_) {}
}

function renderInlineMd(val) {
  return escHtml(val)
    .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
    .replace(/`([^`]+)`/g, '<code style="background:rgba(148,163,184,.16);padding:.05rem .28rem;border-radius:4px;font-size:.82em">$1</code>');
}

function _renderAgentTokenBar(usage, elapsed) {
  const bar = byId('agentTokenBar');
  const tEl = byId('agentTokenText');
  const cEl = byId('agentContextText');
  if (!bar || !usage || (!usage.session_total && !usage.turn_total && !usage.calls && !usage.session_calls)) {
    if (bar) bar.hidden = true;
    return;
  }
  const fmt = n => (typeof n === 'number' ? n.toLocaleString() : '—');
  bar.hidden = false;
  const latStr = typeof elapsed === 'number' ? ` · ${elapsed}s` : '';
  tEl.innerHTML = `API tokens: <strong>${fmt(usage.turn_in || 0)}</strong> in · <strong>${fmt(usage.turn_out || 0)}</strong> out · Thread total: <strong>${fmt(usage.session_total ?? usage.turn_total ?? 0)}</strong> (${usage.session_calls ?? usage.calls ?? 0} calls)${latStr}`;
  if (typeof usage.context_window === 'number' && usage.context_window > 0 && typeof usage.turn_in === 'number') {
    const pct = ((usage.turn_in / usage.context_window) * 100).toFixed(2);
    cEl.innerHTML = `Context: <strong>${fmt(usage.turn_in)} / ${fmt(usage.context_window)}</strong> (${pct}%)`;
  } else {
    cEl.innerHTML = `Context: <strong>${fmt(usage.turn_in || 0)} / unknown</strong>`;
  }
}

byId('agentToolsAllBtn').onclick = () => {
  document.querySelectorAll('#agentToolsGrid input[type="checkbox"]').forEach(cb => { cb.checked = true; });
  _saveEnabledAgentTools(_getEnabledAgentTools() || []);
};
byId('agentToolsReadOnlyBtn').onclick = () => {
  const roSet = new Set(agentToolSpecs.filter(t => t.category === 'read').map(t => t.id));
  document.querySelectorAll('#agentToolsGrid input[type="checkbox"]').forEach(cb => { cb.checked = roSet.has(cb.dataset.toolId); });
  _saveEnabledAgentTools(_getEnabledAgentTools() || []);
};
byId('agentToolsNoneBtn').onclick = () => {
  document.querySelectorAll('#agentToolsGrid input[type="checkbox"]').forEach(cb => { cb.checked = false; });
  _saveEnabledAgentTools([]);
};

async function loadAgentThreads() {
  syncAgentModelSelectors();
  loadAgentTools();
  try {
    const showArch = byId('agentShowArchived') && byId('agentShowArchived').checked;
    const res = await fetch('/api/agent/threads' + (showArch ? '?archived=1' : ''));
    if (!res.ok) return;
    const data = await res.json();
    const sel = byId('agentThreadSelect');
    const threads = data.threads || [];
    const archBtn = byId('agentArchiveThreadBtn');
    const delBtn = byId('agentDeleteThreadBtn');
    if (!threads.length) {
      sel.innerHTML = '<option value="">No chats yet</option>';
      activeAgentThreadId = '';
      if (archBtn) archBtn.disabled = true;
      if (delBtn) delBtn.disabled = true;
      byId('agentChatLog').innerHTML = '<div class="muted">Start typing below or click New Chat to talk to the SOC Orchestrator Agent.</div>';
      return;
    }
    if (!activeAgentThreadId || !threads.some(t => t.id === activeAgentThreadId)) {
      activeAgentThreadId = threads[0].id;
    }
    sel.innerHTML = threads.map(t => `<option value="${escHtml(t.id)}"${t.id === activeAgentThreadId ? ' selected' : ''}>${t.archived ? '[Archived] ' : ''}${escHtml(t.title)}</option>`).join('');
    const currentThread = threads.find(t => t.id === activeAgentThreadId);
    if (archBtn) {
      archBtn.disabled = false;
      archBtn.textContent = (currentThread && currentThread.archived) ? 'Unarchive' : 'Archive';
    }
    if (delBtn) delBtn.disabled = false;
    await loadAgentMessages(activeAgentThreadId);
  } catch (_) {}
}

async function loadAgentMessages(threadId) {
  const log = byId('agentChatLog');
  if (!threadId) return;
  try {
    const res = await fetch('/api/agent/messages?thread_id=' + encodeURIComponent(threadId));
    if (!res.ok) return;
    const data = await res.json();
    const msgs = data.messages || [];
    if (data.usage) {
      const lastU = msgs.slice().reverse().find(m => m.usage);
      _renderAgentTokenBar({
        turn_in: lastU ? lastU.usage.turn_in : 0,
        turn_out: lastU ? lastU.usage.turn_out : 0,
        session_total: data.usage.total_tokens || 0,
        session_calls: data.usage.calls || 0,
        context_window: data.usage.context_window || null,
      }, lastU ? lastU.usage.elapsed_seconds : undefined);
    }
    if (!msgs.length) {
      log.innerHTML = '<div class="muted">Start typing below to talk to the SOC Orchestrator Agent.</div>';
      return;
    }
    log.innerHTML = msgs.map(m => {
      const tcs = Array.isArray(m.tool_calls) ? m.tool_calls : [];
      const badges = tcs.length
        ? '<div class="agent-tool-badges">' + tcs.map(tc =>
            `<span class="agent-tool-badge${tc.ok === false ? ' err' : ''}" title="${escHtml(tc.summary || '')}">${escHtml(tc.tool)}: ${escHtml(tc.summary || '')}</span>`
          ).join('') + '</div>'
        : '';
      return `<div class="agent-msg ${m.role === 'user' ? 'user' : 'assistant'}">${badges}${renderInlineMd(m.content)}</div>`;
    }).join('');
    log.scrollTop = log.scrollHeight;
  } catch (_) {}
}

async function sendAgentMessage() {
  const input = byId('agentChatInput');
  const statusEl = byId('agentChatStatus');
  const btn = byId('agentChatSendBtn');
  const text = (input.value || '').trim();
  if (!text) return;
  btn.disabled = true;
  input.value = '';
  const startedAt = Date.now();
  setStatusMsg(statusEl, 'Agent thinking / running tools... (0s)', '');
  const timer = setInterval(() => {
    setStatusMsg(statusEl, `Agent thinking / running tools... (${Math.round((Date.now() - startedAt) / 1000)}s)`, '');
  }, 1000);
  try {
    const res = await fetch('/api/agent/chat', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({
        thread_id: activeAgentThreadId,
        message: text,
        model: (byId('agentChatModelSelect') && byId('agentChatModelSelect').value) || (byId('modelSelect') ? byId('modelSelect').value : ''),
        worker_model: (byId('agentWorkerModelSelect') && byId('agentWorkerModelSelect').value) || '',
        tools_mode: (byId('agentToolsModeSelect') && byId('agentToolsModeSelect').value) || 'auto',
        enabled_tools: _getEnabledAgentTools(),
      }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Agent chat failed');
    activeAgentThreadId = data.thread_id || activeAgentThreadId;
    if (data.usage) _renderAgentTokenBar(data.usage, data.elapsed_seconds);
    setStatusMsg(statusEl, '', '');
    await loadAgentThreads();
    await loadAgentMessages(activeAgentThreadId);
  } catch (err) {
    setStatusMsg(statusEl, friendlyFetchError(err, 'Agent chat failed'), 'err');
  } finally {
    clearInterval(timer);
    btn.disabled = false;
  }
}

let agentTaskFilter = 'all';

async function loadAgentTasks() {
  const container = byId('agentTasksList');
  try {
    const res = await fetch('/api/agent/tasks');
    if (!res.ok) return;
    const data = await res.json();
    let tasks = data.tasks || [];
    if (agentTaskFilter !== 'all') {
      const matchIds = new Set(tasks.filter(t => String(t.status || '').toLowerCase() === agentTaskFilter).map(t => t.id));
      tasks = tasks.filter(t => matchIds.has(t.id) || tasks.some(c => matchIds.has(c.id) && c.parent_task_id === t.id));
    }
    if (!tasks.length) {
      container.innerHTML = '<span class="muted">No matching agent tasks.</span>';
      return;
    }
    const renderTaskCard = (t, isChild) => {
      const st = String(t.status || 'running').toLowerCase();
      const role = String(t.role || 'general').toLowerCase();
      const pillCls = st === 'completed' ? 'ok' : (st === 'failed' || st === 'rejected' ? 'err' : (st === 'pending_approval' ? 'warn' : 'ro'));
      const payloadHtml = t.approval_payload ? `<pre class="agent-task-payload">${escHtml(JSON.stringify(t.approval_payload, null, 2))}</pre>` : '';
      const approveBtns = st === 'pending_approval'
        ? `<div class="btn-row" style="margin:0"><button type="button" class="xs success agent-approve-btn" data-id="${escHtml(t.id)}">Approve &amp; Apply</button><button type="button" class="xs danger agent-reject-btn" data-id="${escHtml(t.id)}">Reject</button></div>`
        : '';
      const openBtn = t.job_id
        ? `<button type="button" class="xs secondary agent-open-job-btn" data-job="${escHtml(t.job_id)}">Open Report</button>`
        : '';
      const followUpBtn = (st !== 'running' && role !== 'manager')
        ? `<button type="button" class="xs secondary agent-followup-btn" data-title="${escHtml(t.title)}" data-summary="${escHtml((t.summary || '').slice(0, 300))}">Follow up</button>`
        : '';
      const delBtn = st !== 'running'
        ? `<button type="button" class="xs secondary agent-delete-task-btn" data-id="${escHtml(t.id)}" title="Remove task">×</button>`
        : '';
      const elapsed = typeof t.elapsed_seconds === 'number' ? `<span class="muted" style="font-size:.74rem">${t.elapsed_seconds}s</span>` : '';
      return `<div class="agent-task-card${isChild ? ' child' : ''}">
        <div class="agent-task-head">
          <div style="display:flex;gap:.45rem;align-items:center;flex-wrap:wrap">
            <span class="agent-role-badge ${escHtml(role)}">${escHtml(role.replace('_', ' '))}</span>
            <strong>${escHtml(t.title)}</strong>
          </div>
          <div style="display:flex;gap:.35rem;align-items:center;flex-wrap:wrap">
            ${elapsed}
            <span class="badge ${pillCls}">${escHtml(st.replace('_', ' ').toUpperCase())}</span>
            ${openBtn}
            ${followUpBtn}
            ${delBtn}
          </div>
        </div>
        <div class="muted" style="font-size:.78rem;white-space:pre-wrap">${renderInlineMd(t.summary || t.task_type)}</div>
        ${payloadHtml}
        ${approveBtns}
      </div>`;
    };
    const byIdMap = {};
    tasks.forEach(t => { byIdMap[t.id] = t; });
    const childrenByParent = {};
    const roots = [];
    tasks.forEach(t => {
      if (t.parent_task_id && byIdMap[t.parent_task_id]) {
        (childrenByParent[t.parent_task_id] = childrenByParent[t.parent_task_id] || []).push(t);
      } else {
        roots.push(t);
      }
    });
    container.innerHTML = roots.map(r =>
      renderTaskCard(r, false) + (childrenByParent[r.id] || []).map(c => renderTaskCard(c, true)).join('')
    ).join('');
    container.querySelectorAll('.agent-approve-btn').forEach(btn => {
      btn.onclick = () => decideAgentTask(btn.dataset.id, 'approve');
    });
    container.querySelectorAll('.agent-reject-btn').forEach(btn => {
      btn.onclick = () => decideAgentTask(btn.dataset.id, 'reject');
    });
    container.querySelectorAll('.agent-delete-task-btn').forEach(btn => {
      btn.onclick = async () => {
        await fetch('/api/agent/tasks/' + encodeURIComponent(btn.dataset.id) + '/delete', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: '{}'});
        loadAgentTasks();
      };
    });
    container.querySelectorAll('.agent-followup-btn').forEach(btn => {
      btn.onclick = () => {
        setActiveTab('agentChat');
        const inp = byId('agentChatInput');
        if (inp) {
          inp.value = `Follow up on ${btn.dataset.title} (${btn.dataset.summary}): `;
          inp.focus();
        }
      };
    });
    container.querySelectorAll('.agent-open-job-btn').forEach(btn => {
      btn.onclick = async () => {
        const jid = btn.dataset.job;
        const r = await fetch('/api/submissions/' + jid);
        if (!r.ok) return;
        const d = await r.json();
        jobId = jid;
        consoleOriginTab = 'history';
        setActiveTab('history');
        closeStream();
        clearTerminal();
        renderStatus(d);
        if (d.state === 'running') connectStream(jid);
      };
    });
  } catch (_) {}
}

async function decideAgentTask(taskId, decision) {
  try {
    const res = await fetch('/api/agent/tasks/' + encodeURIComponent(taskId) + '/decision', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({decision}),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Action failed');
    await loadAgentTasks();
  } catch (err) {
    alert(friendlyFetchError(err, 'Failed to ' + decision + ' task'));
  }
}

byId('agentNewThreadBtn').onclick = async () => {
  const res = await fetch('/api/agent/threads', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({title: 'New SOC Chat'})});
  if (!res.ok) return;
  const data = await res.json();
  activeAgentThreadId = data.thread.id;
  await loadAgentThreads();
};
byId('agentThreadSelect').onchange = async ev => {
  activeAgentThreadId = ev.target.value;
  await loadAgentThreads();
};
byId('agentShowArchived').onchange = loadAgentThreads;
byId('agentArchiveThreadBtn').onclick = async () => {
  if (!activeAgentThreadId) return;
  const isUnarchiving = byId('agentArchiveThreadBtn').textContent === 'Unarchive';
  const res = await fetch('/api/agent/threads/' + encodeURIComponent(activeAgentThreadId) + '/archive', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({archived: !isUnarchiving}),
  });
  if (!res.ok) return;
  if (!isUnarchiving) activeAgentThreadId = '';
  await loadAgentThreads();
};
byId('agentDeleteThreadBtn').onclick = async () => {
  if (!activeAgentThreadId) return;
  if (!confirm('Delete this chat thread and its messages?')) return;
  const res = await fetch('/api/agent/threads/' + encodeURIComponent(activeAgentThreadId) + '/delete', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: '{}',
  });
  if (!res.ok) return;
  activeAgentThreadId = '';
  await loadAgentThreads();
};
byId('agentChatSendBtn').onclick = sendAgentMessage;
byId('agentChatInput').addEventListener('keydown', ev => {
  if (ev.key === 'Enter' && !ev.shiftKey) { ev.preventDefault(); sendAgentMessage(); }
});
byId('agentTasksRefreshBtn').onclick = loadAgentTasks;
byId('agentTasksClearBtn').onclick = async () => {
  await fetch('/api/agent/tasks/clear-finished', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: '{}'});
  loadAgentTasks();
};
document.querySelectorAll('#agentTaskFilters button').forEach(btn => {
  btn.onclick = () => {
    agentTaskFilter = btn.dataset.filter;
    document.querySelectorAll('#agentTaskFilters button').forEach(b => {
      b.classList.toggle('active', b === btn);
      b.classList.toggle('secondary', b !== btn);
    });
    loadAgentTasks();
  };
});
// --- Single-Box Centered SPL Zoom Modal (click any of the 4 Correlation/Drilldown boxes) ---
let activeZoomTargetId = null;
let activeZoomReadOnly = true;

function openSplZoomModal(sourceId, title, subtitle, readOnly) {
  const src = byId(sourceId);
  if (!src) return;
  activeZoomTargetId = sourceId;
  activeZoomReadOnly = Boolean(readOnly);
  byId('splZoomTitle').textContent = title;
  byId('splZoomSubtitle').textContent = subtitle || (loadedRuleDef ? loadedRuleDef.title : '');
  const area = byId('splZoomArea');
  area.value = src.value || '';
  area.readOnly = activeZoomReadOnly;
  area.classList.toggle('spl-area-ro', activeZoomReadOnly);
  byId('splZoomModeNote').textContent = activeZoomReadOnly
    ? 'Read-only original from Splunk. Use Copy SPL to copy.'
    : 'Editable — changes sync back to the Rule Editor automatically.';
  byId('splZoomCopyBtn').textContent = 'Copy SPL';
  byId('splZoomModal').hidden = false;
  setTimeout(() => area.focus(), 20);
}

function closeSplZoomModal() {
  const modal = byId('splZoomModal');
  if (!modal || modal.hidden) return;
  if (activeZoomTargetId && !activeZoomReadOnly) {
    const src = byId(activeZoomTargetId);
    if (src && src.value !== byId('splZoomArea').value) {
      src.value = byId('splZoomArea').value;
      autoSizeSplArea(src);
      resetRuleApproval();
    }
  }
  modal.hidden = true;
  activeZoomTargetId = null;
}

byId('splZoomArea').addEventListener('input', () => {
  if (activeZoomTargetId && !activeZoomReadOnly) {
    const src = byId(activeZoomTargetId);
    if (src) {
      src.value = byId('splZoomArea').value;
      resetRuleApproval();
    }
  }
});
byId('splZoomFormatBtn').onclick = () => {
  const area = byId('splZoomArea');
  area.value = formatSplPretty(area.value);
  if (activeZoomTargetId && !activeZoomReadOnly) {
    const src = byId(activeZoomTargetId);
    if (src) { src.value = area.value; resetRuleApproval(); }
  }
};
byId('splZoomCopyBtn').onclick = async () => {
  const text = byId('splZoomArea').value || '';
  try {
    await navigator.clipboard.writeText(text);
  } catch (_) {
    const area = byId('splZoomArea');
    area.select();
    document.execCommand('copy');
  }
  byId('splZoomCopyBtn').textContent = 'Copied!';
  setTimeout(() => { byId('splZoomCopyBtn').textContent = 'Copy SPL'; }, 1200);
};
byId('splZoomCloseBtn').onclick = closeSplZoomModal;
byId('splZoomDoneBtn').onclick = closeSplZoomModal;
byId('splZoomModal').onclick = ev => { if (ev.target === byId('splZoomModal')) closeSplZoomModal(); };

[
  ['ruleSearchOrig', 'Correlation Search — Original', true],
  ['ruleSearchEdit', 'Correlation Search — Suggested / Proposed', false],
  ['ruleDrilldownOrig', 'Drilldown Search — Original', true],
  ['ruleDrilldownEdit', 'Drilldown Search — Suggested / Proposed', false],
].forEach(([id, label, ro]) => {
  const el = byId(id);
  if (!el) return;
  el.addEventListener('click', () => {
    openSplZoomModal(id, label, loadedRuleDef ? loadedRuleDef.title : '', ro);
  });
});
</script>
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    app: InvestigationWebApp
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: object) -> None:
        return

    def send_json(self, status: int, data: dict[str, Any]) -> None:
        body = json.dumps(data, default=str).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _stream_sse(self, job_id: str, since_seq: int) -> None:
        with self.app.lock:
            job = self.app.jobs.get(job_id)
        if not job:
            self.send_json(HTTPStatus.NOT_FOUND, {"error": "Submission was not found."})
            return

        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()
        self.close_connection = True

        def write_event(event_name: str, payload: dict[str, Any], event_id: int | None = None) -> None:
            chunks: list[str] = []
            if event_id is not None:
                chunks.append(f"id: {event_id}\n")
            chunks.append(f"event: {event_name}\n")
            chunks.append(f"data: {json.dumps(payload, default=str)}\n\n")
            self.wfile.write("".join(chunks).encode("utf-8"))
            self.wfile.flush()

        last_sent = since_seq
        last_state = ""
        last_progress = -1
        try:
            while True:
                with self.app.lock:
                    pending = [ev for ev in job.events if ev["seq"] > last_sent]
                    state = job.state
                    progress = job.progress_percent
                for ev in pending:
                    write_event("line", ev, event_id=ev["seq"])
                    last_sent = ev["seq"]
                if pending or state != last_state or progress != last_progress:
                    status_payload = self.app.job_status(job_id)
                    status_payload["events"] = []
                    write_event("status", status_payload)
                    last_state = state
                    last_progress = progress
                if state in {"completed", "failed", "cancelled"}:
                    final_payload = self.app.job_status(job_id)
                    final_payload["events"] = []
                    write_event("done", final_payload)
                    return
                with job.condition:
                    notified = job.condition.wait(timeout=SSE_HEARTBEAT_SECONDS)
                if not notified:
                    self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
            return

    def _read_optional_json_body(self) -> dict[str, Any]:
        content_length = int(self.headers.get("Content-Length", "0") or "0")
        if content_length == 0:
            return {}
        if content_length > investigator.AD_HOC_MAX_INPUT_BYTES + 20_000:
            raise ValueError("Request is too large.")
        raw = self.rfile.read(content_length).decode("utf-8").strip()
        if not raw:
            return {}
        parsed = json.loads(raw)
        if not isinstance(parsed, dict):
            raise ValueError("Request JSON body must be an object.")
        return parsed

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)
        try:
            if path == "/":
                body = PAGE.encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if path == "/api/health":
                self.send_json(HTTPStatus.OK, self.app.health_status())
                return
            if path == "/api/environment":
                self.send_json(HTTPStatus.OK, self.app.health_status())
                return
            if path == "/api/playbooks":
                refresh = query.get("refresh", ["0"])[0] in {"1", "true", "yes"}
                self.send_json(HTTPStatus.OK, {"contracts": self.app.get_contracts(refresh=refresh)})
                return
            if path == "/api/sop":
                rule_name = query.get("rule", [""])[0]
                self.send_json(HTTPStatus.OK, self.app.lookup_sop(rule_name))
                return
            if path == "/api/notables":
                refresh = query.get("refresh", ["0"])[0] in {"1", "true", "yes"}
                status = query.get("status", ["open"])[0]
                try:
                    self.send_json(HTTPStatus.OK, {"notables": self.app.list_notables(force_refresh=refresh, status=status)})
                except Exception as exc:
                    self.send_json(HTTPStatus.BAD_GATEWAY, {"error": _friendly_splunk_error(str(exc))})
                return
            if path == "/api/splunk/owners":
                refresh = query.get("refresh", ["0"])[0] in {"1", "true", "yes"}
                try:
                    self.send_json(HTTPStatus.OK, self.app.list_splunk_owners(force_refresh=refresh))
                except Exception as exc:
                    self.send_json(HTTPStatus.BAD_GATEWAY, {"error": _friendly_splunk_error(str(exc))})
                return
            if path == "/api/rules/definition":
                rule_name = query.get("name", [""])[0]
                app = query.get("app", [""])[0]
                owner = query.get("owner", [""])[0]
                try:
                    self.send_json(HTTPStatus.OK, self.app.get_rule_definition(rule_name, app=app, owner=owner))
                except ValueError as exc:
                    self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                except Exception as exc:
                    self.send_json(HTTPStatus.BAD_GATEWAY, {"error": _friendly_splunk_error(str(exc))})
                return
            if path == "/api/cves/recent":
                tab = query.get("tab", ["priority"])[0]
                refresh = query.get("refresh", ["0"])[0] in {"1", "true", "yes"}
                self.send_json(HTTPStatus.OK, self.app.list_recent_cves(tab=tab, force_refresh=refresh))
                return
            if path == "/api/cves/lookup":
                cve_id = query.get("cve_id", [""])[0]
                try:
                    self.send_json(HTTPStatus.OK, self.app.lookup_cve(cve_id))
                except ValueError as exc:
                    self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                except KeyError as exc:
                    self.send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                return
            if path == "/api/submissions":
                self.send_json(HTTPStatus.OK, {"jobs": self.app.list_jobs()})
                return
            if path == "/api/auto-triage":
                self.send_json(HTTPStatus.OK, self.app.auto_triage_status())
                return
            if path == "/api/agent/tools":
                from agent_chat import TOOL_SPECS
                self.send_json(HTTPStatus.OK, {"tools": TOOL_SPECS})
                return
            if path == "/api/agent/threads":
                inc_arch = query.get("archived", ["0"])[0] in {"1", "true", "yes"}
                self.send_json(HTTPStatus.OK, {"threads": self.app.agent_chat.list_threads(include_archived=inc_arch)})
                return
            if path == "/api/agent/messages":
                tid = query.get("thread_id", [""])[0]
                self.send_json(
                    HTTPStatus.OK,
                    {
                        "messages": self.app.agent_chat.get_messages(tid) if tid else [],
                        "usage": self.app.agent_chat.get_thread_usage(tid) if tid else None,
                    },
                )
                return
            if path == "/api/agent/tasks":
                self.send_json(HTTPStatus.OK, {"tasks": self.app.agent_chat.list_tasks()})
                return
            match_events = re.fullmatch(r"/api/submissions/([0-9a-f-]+)/events", path)
            if match_events:
                since_raw = query.get("since", [self.headers.get("Last-Event-ID", "0")])[0]
                since_seq = int(since_raw) if str(since_raw).isdigit() else 0
                self._stream_sse(match_events.group(1), since_seq)
                return
            match_report = re.fullmatch(r"/api/submissions/([0-9a-f-]+)/report", path)
            if match_report:
                try:
                    self.send_json(HTTPStatus.OK, self.app.read_report(match_report.group(1)))
                except KeyError as exc:
                    self.send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                except ValueError as exc:
                    self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            match = re.fullmatch(r"/api/submissions/([0-9a-f-]+)", path)
            if match:
                try:
                    self.send_json(HTTPStatus.OK, self.app.job_status(match.group(1)))
                except KeyError as exc:
                    self.send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                return
            self.send_json(HTTPStatus.NOT_FOUND, {"error": "Not found."})
        except Exception as exc:
            self.send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})

    def do_DELETE(self) -> None:
        path = urlparse(self.path).path
        match = re.fullmatch(r"/api/submissions/([0-9a-f-]+)", path)
        if not match:
            self.send_json(HTTPStatus.NOT_FOUND, {"error": "Not found."})
            return
        try:
            self.app.delete_job(match.group(1))
            self.send_json(HTTPStatus.OK, {"deleted": match.group(1)})
        except KeyError as exc:
            self.send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
        except ValueError as exc:
            self.send_json(HTTPStatus.CONFLICT, {"error": str(exc)})

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        try:
            if path == "/api/environment":
                body = self._read_optional_json_body()
                health = self.app.switch_environment(str((body or {}).get("environment") or ""))
                self.send_json(HTTPStatus.OK, health)
                return
            if path == "/api/auto-triage":
                body = self._read_optional_json_body() or {}
                self.send_json(HTTPStatus.OK, self.app.configure_auto_triage(body))
                return
            if path == "/api/submissions/batch":
                body = self._read_optional_json_body() or {}
                self.send_json(HTTPStatus.OK, self.app.batch_jobs_action(body.get("ids") or [], body.get("action") or ""))
                return
            match_archive = re.fullmatch(r"/api/submissions/([0-9a-f-]+)/archive", path)
            if match_archive:
                body = self._read_optional_json_body() or {}
                archived = True if "archived" not in body else bool(body.get("archived"))
                self.send_json(HTTPStatus.OK, self.app.set_job_archived(match_archive.group(1), archived=archived))
                return
            match_start = re.fullmatch(r"/api/submissions/([0-9a-f-]+)/start", path)
            if match_start:
                body = self._read_optional_json_body()
                if body:
                    self.app.start_job(
                        match_start.group(1),
                        model=body.get("model"),
                        live=body.get("live"),
                        thinking_effort=body.get("thinking_effort"),
                        conclusion_model=body.get("conclusion_model"),
                    )
                else:
                    self.app.start_job(match_start.group(1))
                self.send_json(HTTPStatus.ACCEPTED, self.app.job_status(match_start.group(1)))
                return
            match_cancel = re.fullmatch(r"/api/submissions/([0-9a-f-]+)/cancel", path)
            if match_cancel:
                self.app.cancel_job(match_cancel.group(1))
                self.send_json(HTTPStatus.ACCEPTED, self.app.job_status(match_cancel.group(1)))
                return
            if path == "/api/demo-stream":
                body = self._read_optional_json_body()
                job_id = self.app.stage_demo(model=str(body.get("model") or DEFAULT_MODEL))
                self.send_json(HTTPStatus.CREATED, self.app.job_status(job_id))
                return
            payload = self._read_optional_json_body()
            if path == "/api/redact":
                from redact_text import redact_text_payload
                self.send_json(HTTPStatus.OK, redact_text_payload(str(payload.get("text") or "")))
                return
            if path == "/api/submissions":
                job_id = self.app.stage_submission(payload)
                self.send_json(HTTPStatus.CREATED, self.app.job_status(job_id))
                return
            if path == "/api/notable-submissions":
                job_id = self.app.stage_notable(payload)
                self.send_json(HTTPStatus.CREATED, self.app.job_status(job_id))
                return
            if path == "/api/notables/assign":
                try:
                    result = self.app.assign_notable(
                        str((payload or {}).get("event_id") or ""),
                        str((payload or {}).get("owner") or ""),
                        status=str((payload or {}).get("status") or ""),
                        comment=str((payload or {}).get("comment") or ""),
                    )
                    self.send_json(HTTPStatus.OK, result)
                except ValueError as exc:
                    self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                except Exception as exc:
                    self.send_json(HTTPStatus.BAD_GATEWAY, {"error": _friendly_splunk_error(str(exc))})
                return
            if path == "/api/notables/update":
                body = payload or {}
                try:
                    result = self.app.update_notable(
                        str(body.get("event_id") or ""),
                        owner=body.get("owner"),
                        status=body.get("status"),
                        urgency=body.get("urgency"),
                        disposition=body.get("disposition"),
                        comment=body.get("comment"),
                    )
                    self.send_json(HTTPStatus.OK, result)
                except ValueError as exc:
                    self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                except Exception as exc:
                    self.send_json(HTTPStatus.BAD_GATEWAY, {"error": _friendly_splunk_error(str(exc))})
                return
            if path == "/api/rules/diff":
                body = payload or {}
                try:
                    result = self.app.preview_rule_diff(
                        str(body.get("search_name") or ""),
                        proposed_search=body.get("proposed_search"),
                        proposed_drilldown=body.get("proposed_drilldown"),
                        app=str(body.get("app") or ""),
                        owner=str(body.get("owner") or ""),
                        current_override=body.get("current") if isinstance(body.get("current"), dict) else None,
                    )
                    self.send_json(HTTPStatus.OK, result)
                except ValueError as exc:
                    self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                except Exception as exc:
                    self.send_json(HTTPStatus.BAD_GATEWAY, {"error": _friendly_splunk_error(str(exc))})
                return
            if path == "/api/rules/suggest-tune":
                body = payload or {}
                try:
                    result = self.app.suggest_rule_tune(
                        search_name=str(body.get("search_name") or ""),
                        current_search=str(body.get("current_search") or ""),
                        current_drilldown=str(body.get("current_drilldown") or ""),
                        tuning_recommendation=str(body.get("tuning_recommendation") or ""),
                        verdict=str(body.get("verdict") or ""),
                        verdict_summary=str(body.get("verdict_summary") or ""),
                        closure_note=str(body.get("closure_note") or ""),
                        model=str(body.get("model") or ""),
                    )
                    self.send_json(HTTPStatus.OK, result)
                except ValueError as exc:
                    self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                except Exception as exc:
                    self.send_json(HTTPStatus.BAD_GATEWAY, {"error": str(exc)})
                return
            if path == "/api/rules/update":
                body = payload or {}
                try:
                    result = self.app.apply_rule_update(
                        str(body.get("search_name") or ""),
                        proposed_search=body.get("proposed_search"),
                        proposed_drilldown=body.get("proposed_drilldown"),
                        app=str(body.get("app") or ""),
                        owner=str(body.get("owner") or ""),
                        approved=bool(body.get("approved") is True),
                    )
                    self.send_json(HTTPStatus.OK, result)
                except ValueError as exc:
                    self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                except Exception as exc:
                    self.send_json(HTTPStatus.BAD_GATEWAY, {"error": _friendly_splunk_error(str(exc))})
                return
            match_cve = re.fullmatch(r"/api/cves/([A-Za-z0-9-]+)/investigate", path)
            if match_cve:
                self.send_json(HTTPStatus.OK, self.app.investigate_cve(match_cve.group(1), payload or {}))
                return
            if path == "/api/agent/threads":
                title = str((payload or {}).get("title") or "New SOC Chat")
                self.send_json(HTTPStatus.OK, {"thread": self.app.agent_chat.create_thread(title)})
                return
            if path == "/api/agent/chat":
                body = payload or {}
                try:
                    out = self.app.agent_chat.send_message(
                        str(body.get("thread_id") or ""),
                        str(body.get("message") or ""),
                        model=str(body.get("model") or ""),
                        worker_model=str(body.get("worker_model") or ""),
                        tools_mode=str(body.get("tools_mode") or "auto"),
                        enabled_tools=body.get("enabled_tools") if isinstance(body.get("enabled_tools"), list) else None,
                    )
                    self.send_json(HTTPStatus.OK, out)
                except ValueError as exc:
                    self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                except Exception as exc:
                    self.send_json(HTTPStatus.BAD_GATEWAY, {"error": str(exc)})
                return
            match_thread_arch = re.fullmatch(r"/api/agent/threads/([A-Za-z0-9_-]+)/archive", path)
            if match_thread_arch:
                body = payload or {}
                try:
                    res = self.app.agent_chat.archive_thread(
                        match_thread_arch.group(1),
                        bool(body.get("archived", True)),
                    )
                    self.send_json(HTTPStatus.OK, res)
                except ValueError as exc:
                    self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            match_thread_del = re.fullmatch(r"/api/agent/threads/([A-Za-z0-9_-]+)/delete", path)
            if match_thread_del:
                try:
                    res = self.app.agent_chat.delete_thread(match_thread_del.group(1))
                    self.send_json(HTTPStatus.OK, res)
                except ValueError as exc:
                    self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            if path == "/api/agent/tasks/clear-finished":
                self.send_json(HTTPStatus.OK, self.app.agent_chat.clear_finished_tasks())
                return
            match_task_del = re.fullmatch(r"/api/agent/tasks/([A-Za-z0-9_-]+)/delete", path)
            if match_task_del:
                try:
                    self.send_json(HTTPStatus.OK, self.app.agent_chat.delete_task(match_task_del.group(1)))
                except ValueError as exc:
                    self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            match_agent_decision = re.fullmatch(r"/api/agent/tasks/([A-Za-z0-9_-]+)/decision", path)
            if match_agent_decision:
                body = payload or {}
                try:
                    res = self.app.agent_chat.decide_task(
                        match_agent_decision.group(1),
                        str(body.get("decision") or ""),
                    )
                    self.send_json(HTTPStatus.OK, res)
                except ValueError as exc:
                    self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                except Exception as exc:
                    self.send_json(HTTPStatus.BAD_GATEWAY, {"error": _friendly_splunk_error(str(exc))})
                return
            self.send_json(HTTPStatus.NOT_FOUND, {"error": "Not found."})
        except (KeyError, ValueError, json.JSONDecodeError) as exc:
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
        except OSError as exc:
            self.send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the local analyst evidence investigation web app.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--environment", choices=list(investigator.runner.VALID_ENVIRONMENTS), default=investigator.runner.active_environment())
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535.")
    Handler.app = InvestigationWebApp(Path(__file__).parent, args.environment)
    Handler.app.cve_cache.start_background_refresh()
    server = ReuseThreadingHTTPServer((args.host, args.port), Handler)
    print(f"Splunk Evidence Investigator [{args.environment}]: http://{args.host}:{args.port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        Handler.app.cleanup()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

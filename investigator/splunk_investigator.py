#!/usr/bin/env python3
"""Read-only Splunk investigation runner supporting Cloud ES (cloudes) and Lab Splunk.

Never writes to Splunk, never embeds credentials, and rejects unbounded ``index=*`` searches.
"""
from __future__ import annotations

import argparse
import base64
import csv
import http.cookiejar
import io
import json
import os
import re
import shutil
import sqlite3
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
PACKAGE_ROOT = HERE.parent


def _load_dotenv_into_environ(env_path: Path) -> None:
    if not env_path.is_file():
        return
    try:
        lines = env_path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip().strip('"').strip("'")
        if key and val and key not in os.environ:
            os.environ[key] = val


_load_dotenv_into_environ(PACKAGE_ROOT / ".env")
_helpers_subdir = PACKAGE_ROOT / "splunk_helpers"
HELPERS_DIR = _helpers_subdir if _helpers_subdir.is_dir() else PACKAGE_ROOT
PLAYBOOKS = PACKAGE_ROOT
_rest_in_helpers = HELPERS_DIR / "Invoke-CloudEsSplunkRest.ps1"
REST_CLIENT = _rest_in_helpers if _rest_in_helpers.is_file() else PACKAGE_ROOT / "Invoke-CloudEsSplunkRest.ps1"
CONFIG_DIR = HERE / "config"
DEFAULT_ENVIRONMENT = os.environ.get("SPLUNK_INVESTIGATOR_ENVIRONMENT", "local")
DEFAULT_OUTPUT = PACKAGE_ROOT / "reports" / "SplunkInvestigations"
GATEWAY_URL = "https://llm-legacy.example.invalid/server/openai/v1/chat/completions"
PSQL = Path(os.environ.get("SPLUNK_INVESTIGATOR_PSQL", r"C:\Program Files\PostgreSQL\18\bin\psql.exe"))
DATABASE_NAME = os.environ.get("SPLUNK_INVESTIGATOR_DATABASE", "splunk_investigations")
DATABASE_HOST = os.environ.get("SPLUNK_INVESTIGATOR_PGHOST", "localhost")
DATABASE_PORT = os.environ.get("SPLUNK_INVESTIGATOR_PGPORT", "5432")
DATABASE_USER = os.environ.get("SPLUNK_INVESTIGATOR_PGUSER", "postgres")
SEARCH_TIMEOUT_SECONDS = int(os.environ.get("SPLUNK_INVESTIGATOR_SEARCH_TIMEOUT", "180"))
PSQL_TIMEOUT_SECONDS = int(os.environ.get("SPLUNK_INVESTIGATOR_PSQL_TIMEOUT", "60"))
PLAYBOOK_SKIP_DIRS = {
    "splunk_helpers", "splunk-cloud-correlation-search", "__pycache__", ".git", ".venv",
    "node_modules", "investigator", "reports", "tests", "llm", "demo",
}
VALID_ENVIRONMENTS = ("local", "lab", "cloud-es")
LAB_STARTER_ROOT = HERE / "playbooks-lab"
_ACTIVE_ENVIRONMENT: str | None = None
GATEWAY_MODELS = {
    "1": ("model-test-1", "GPT 5.4"),
    "2": ("model-test-2", "GPT 5.6"),
    "3": ("model-test-3", "GPT 5.6 Pro"),
    "4": ("claude-sonnet-5", "Claude Sonnet 5"),
}
GEMINI_MODELS = {
    "gemini-4-neon": "Gemini 4 Neon",
    "gemini-4-hydrogen": "Gemini 4 Hydrogen",
    "gemini-4-carbon": "Gemini 4 Carbon",
    "gemini-4-argon": "Gemini 4 Argon",
    "gemini-4-neon-withtools": "Gemini 4 Neon (with tools)",
    "gemini-4-hydrogen-withtools": "Gemini 4 Hydrogen (with tools)",
    "gemini-4-carbon-withtools": "Gemini 4 Carbon (with tools)",
    "gemini-4-argon-withtools": "Gemini 4 Argon (with tools)",
    "gemini-3.8-flash-withtools": "Gemini 3.8 Flash",
    "gemini-2.5-flash": "Gemini 2.5 Flash",
    "gemini-2.5-pro": "Gemini 2.5 Pro",
    "mock": "Offline Planner (mock)",
}
PLANNER_MODELS = {model_id: label for model_id, label in GATEWAY_MODELS.values()}
PLANNER_MODELS.update(GEMINI_MODELS)
PLANNER_MODELS["deterministic"] = "Deterministic Planner (offline)"


@dataclass
class SearchResult:
    name: str
    spl: str
    earliest: str
    latest: str
    rows: list[dict[str, Any]]


class SearchError(RuntimeError):
    pass


@dataclass(frozen=True)
class EnvironmentProfile:
    environment_id: str
    display_name: str
    base_url: str
    transport: str
    rest_client: Path
    database_name: str
    default_username: str = "splunk_analyst"
    verify_tls: bool = True
    reports_directory: Path | None = None
    requires_windows_powershell: bool = False
    requires_cac: bool = False


def active_environment() -> str:
    env = _ACTIVE_ENVIRONMENT or os.environ.get("SPLUNK_INVESTIGATOR_ENVIRONMENT") or DEFAULT_ENVIRONMENT
    return env.strip().lower()


def set_active_environment(environment: str | None) -> EnvironmentProfile:
    global _ACTIVE_ENVIRONMENT
    profile = load_environment_profile(environment)
    _ACTIVE_ENVIRONMENT = profile.environment_id
    return profile


def load_environment_profile(environment: str | None = None) -> EnvironmentProfile:
    """Load a checked-in environment profile without storing any credentials."""
    name = (environment or active_environment()).strip().lower()
    if name not in VALID_ENVIRONMENTS:
        raise ValueError("environment must be one of: local, lab, cloud-es")
    path = CONFIG_DIR / f"{name}.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"Unable to load environment profile: {path}") from exc
    rest_raw = str(data.get("rest_client") or "").strip()
    client_path = (CONFIG_DIR / rest_raw).resolve() if rest_raw else CONFIG_DIR
    report_name = data.get("reports_directory_name") or data.get("reports_subdirectory")
    report_dir = (DEFAULT_OUTPUT.parent / report_name) if report_name else DEFAULT_OUTPUT
    env_id = str(data["environment_id"])
    base_url = str(data["base_url"])
    if env_id == "cloud-es":
        base_url = os.environ.get("SPLUNK_CLOUD_ES_URL", "").strip() or base_url
    elif env_id == "lab":
        base_url = os.environ.get("SPLUNK_ENV_A_URL", "").strip() or base_url
    return EnvironmentProfile(
        environment_id=env_id,
        display_name=str(data["display_name"]),
        base_url=base_url,
        transport=str(data["transport"]),
        rest_client=client_path,
        database_name=str(data.get("database_name", DATABASE_NAME)),
        default_username=str(data.get("default_username", "splunk_analyst")),
        verify_tls=bool(data.get("verify_tls", True)),
        reports_directory=report_dir,
        requires_windows_powershell=bool(data.get("requires_windows_powershell", False)),
        requires_cac=bool(data.get("requires_cac", False)),
    )


def list_environment_profiles() -> list[dict[str, Any]]:
    """Return switchable Splunk targets for the web UI (no credentials)."""
    profiles: list[dict[str, Any]] = []
    labels = {
        "local": "Offline (no Splunk)",
        "lab": "Splunk R",
        "cloud-es": "Splunk D",
    }
    for name in VALID_ENVIRONMENTS:
        profile = load_environment_profile(name)
        profiles.append({
            "id": profile.environment_id,
            "label": labels.get(name, profile.display_name),
            "display_name": profile.display_name,
            "base_url": profile.base_url,
            "transport": profile.transport,
            "requires_cac": profile.requires_cac,
            "requires_windows_powershell": profile.requires_windows_powershell,
            "splunk_connected": profile.transport not in {"none", "local", ""},
        })
    return profiles


def splunk_connected(environment: str | None = None) -> bool:
    try:
        profile = load_environment_profile(environment)
    except Exception:
        return False
    return profile.transport not in {"none", "local", ""}


def active_database_name(environment: str | None = None) -> str:
    override = os.environ.get("SPLUNK_INVESTIGATOR_DATABASE", "").strip()
    if override:
        return override
    try:
        return load_environment_profile(environment).database_name
    except Exception:
        return DATABASE_NAME


def active_output_dir(environment: str | None = None) -> Path:
    try:
        profile = load_environment_profile(environment)
        return profile.reports_directory or DEFAULT_OUTPUT
    except Exception:
        return DEFAULT_OUTPUT


def _print_live_search_header(name: str, spl: str, earliest: str, latest: str, max_rows: int, target: str = "") -> None:
    print(f"\n=== SEARCH: {name} ===", flush=True)
    if target:
        print(f"Target: {target}", flush=True)
    print(f"SPL: {spl}", flush=True)
    print(f"Window: {earliest} to {latest}; row cap: {max_rows}", flush=True)
    print("Executing read-only search...", flush=True)


def _print_live_search_rows(rows: list[dict[str, Any]], elapsed: float) -> None:
    print(f"Results: {len(rows)} ({elapsed:.1f}s)", flush=True)
    fields = sorted({field for row in rows[:10] for field in row})
    print(f"Fields: {', '.join(fields) if fields else '-'}", flush=True)
    for number, row in enumerate(rows[:10], start=1):
        print(f"Result {number}: {json.dumps(row, ensure_ascii=False)}", flush=True)
    if len(rows) > 10:
        print(f"... {len(rows) - 10} additional rows stored locally and in the JSON export.", flush=True)


class RdteSplunkClient:
    """Pure-Python Lab Splunk client using Splunk Web local-login (:8000) and async jobs."""

    def __init__(
        self,
        profile: EnvironmentProfile,
        max_rows: int = 100,
        display_results: bool = False,
        username: str | None = None,
        password: str | None = None,
        poll_interval: float = 1.0,
    ) -> None:
        if not 1 <= max_rows <= 10_000:
            raise ValueError("max_rows must be between 1 and 10000")
        self.profile = profile
        self.max_rows = max_rows
        self.display_results = display_results
        self.username = (
            username
            or os.environ.get("SPLUNK_Lab_USERNAME")
            or os.environ.get("SPLUNK_USER")
            or profile.default_username
        )
        self.password = (
            password
            or os.environ.get("SPLUNK_Lab_PASSWORD")
            or os.environ.get("SPLUNK_INVESTIGATOR_Lab_PASSWORD")
            or os.environ.get("SPLUNK_PASSWORD")
            or ""
        )
        self.timeout = int(os.environ.get("SPLUNK_INVESTIGATOR_SEARCH_TIMEOUT", str(SEARCH_TIMEOUT_SECONDS)))
        self.poll_interval = poll_interval
        self._jar: http.cookiejar.CookieJar | None = None
        self._opener: urllib.request.OpenerDirector | None = None
        self._csrf: str = ""

    def _build_opener(self) -> tuple[http.cookiejar.CookieJar, urllib.request.OpenerDirector]:
        jar = http.cookiejar.CookieJar()
        handlers: list[urllib.request.BaseHandler] = [urllib.request.HTTPCookieProcessor(jar)]
        if self.profile.base_url.lower().startswith("https://"):
            ssl_ctx = ssl.create_default_context() if self.profile.verify_tls else ssl._create_unverified_context()
            handlers.append(urllib.request.HTTPSHandler(context=ssl_ctx))
        return jar, urllib.request.build_opener(*handlers)

    def _open(
        self,
        opener: urllib.request.OpenerDirector,
        url: str,
        data: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
    ) -> bytes:
        encoded = urllib.parse.urlencode(data).encode("utf-8") if data is not None else None
        req_headers = {"User-Agent": "splunk_helpers-Splunk-Investigator/2.0", **(headers or {})}
        if encoded is not None and "Content-Type" not in req_headers:
            req_headers["Content-Type"] = "application/x-www-form-urlencoded"
        request = urllib.request.Request(url, data=encoded, headers=req_headers)
        with opener.open(request, timeout=self.timeout) as response:
            return response.read()

    def _ensure_session(self, force: bool = False) -> tuple[urllib.request.OpenerDirector, str]:
        if not force and self._opener is not None and self._csrf:
            return self._opener, self._csrf
        if not self.password:
            raise SearchError(
                "SPLUNK_Lab_PASSWORD (or SPLUNK_PASSWORD) is not set. "
                "Local Lab credentials are never stored in config files."
            )
        jar, opener = self._build_opener()
        base = self.profile.base_url.rstrip("/")
        html = self._open(opener, f"{base}/en-US/account/login?loginType=splunk").decode("utf-8", errors="replace")
        cval = next((cookie.value for cookie in jar if cookie.name == "cval"), "")
        if not cval:
            match = re.search(r'name=["\']cval["\'][^>]*value=["\']([^"\']+)', html, re.IGNORECASE)
            if not match:
                match = re.search(r'value=["\']([^"\']+)["\'][^>]*name=["\']cval["\']', html, re.IGNORECASE)
            cval = match.group(1) if match else ""
        if not cval:
            raise SearchError(f"Lab login page at {base} did not return a cval cookie or form token.")
        login_raw = self._open(
            opener,
            f"{base}/en-US/account/login",
            data={
                "username": self.username,
                "password": self.password,
                "cval": cval,
                "loginType": "splunk",
            },
            headers={"X-Requested-With": "XMLHttpRequest"},
        )
        try:
            login_json = json.loads(login_raw.decode("utf-8"))
        except json.JSONDecodeError as exc:
            raise SearchError("Lab login returned non-JSON response.") from exc
        if str(login_json.get("status", 1)) != "0":
            raise SearchError("Lab local login failed (check SPLUNK_Lab_USERNAME / SPLUNK_Lab_PASSWORD).")
        csrf = next((cookie.value for cookie in jar if cookie.name.startswith("splunkweb_csrf_token")), "")
        if not csrf:
            raise SearchError("Lab login succeeded but did not return a splunkweb_csrf_token cookie.")
        self._jar = jar
        self._opener = opener
        self._csrf = csrf
        return opener, csrf

    @staticmethod
    def _normalize_spl(spl: str) -> str:
        query = spl.strip()
        if not query.startswith("|") and not query.lower().startswith("search "):
            return f"search {query}"
        return query

    def search(self, name: str, spl: str, earliest: str, latest: str) -> SearchResult:
        if "index=*" in spl.lower().replace(" ", ""):
            raise ValueError("Unbounded index=* searches are prohibited.")
        started_at = time.monotonic()
        query = self._normalize_spl(spl)
        base = self.profile.base_url.rstrip("/")
        if self.display_results:
            _print_live_search_header(name, spl, earliest, latest, self.max_rows, target=f"{self.profile.display_name} ({base})")
        try:
            for attempt in range(2):
                opener, csrf = self._ensure_session(force=(attempt == 1))
                headers = {
                    "X-Requested-With": "XMLHttpRequest",
                    "X-Splunk-Form-Key": csrf,
                }
                try:
                    job_raw = self._open(
                        opener,
                        f"{base}/en-US/splunkd/__raw/services/search/v2/jobs",
                        data={
                            "search": query,
                            "earliest_time": earliest,
                            "latest_time": latest,
                            "exec_mode": "normal",
                            "output_mode": "json",
                        },
                        headers=headers,
                    )
                    break
                except urllib.error.HTTPError as exc:
                    if exc.code in {401, 403} and attempt == 0:
                        self._opener = None
                        self._csrf = ""
                        continue
                    raise
            sid = json.loads(job_raw.decode("utf-8")).get("sid")
            if not sid:
                raise SearchError("Lab search job creation did not return a SID.")
            if self.display_results:
                print(f"[lab] Dispatched async search job SID={sid}", flush=True)
            deadline = time.monotonic() + self.timeout
            while time.monotonic() < deadline:
                status_raw = self._open(
                    opener,
                    f"{base}/en-US/splunkd/__raw/services/search/v2/jobs/{urllib.parse.quote(str(sid))}?output_mode=json",
                    headers={"X-Requested-With": "XMLHttpRequest"},
                )
                status_json = json.loads(status_raw.decode("utf-8"))
                content = (status_json.get("entry") or [{}])[0].get("content", {})
                state = str(content.get("dispatchState") or "").upper()
                if state == "DONE":
                    break
                if state == "FAILED":
                    raise SearchError(f"Lab search job {sid} failed.")
                time.sleep(self.poll_interval)
            else:
                raise SearchError(f"Lab search '{name}' timed out after {self.timeout}s.")
            results_raw = self._open(
                opener,
                f"{base}/en-US/splunkd/__raw/services/search/v2/jobs/{urllib.parse.quote(str(sid))}/results?output_mode=json&count={self.max_rows}",
                headers={"X-Requested-With": "XMLHttpRequest"},
            )
            payload = json.loads(results_raw.decode("utf-8"))
            rows = list(payload.get("results", []))[:self.max_rows]
        except SearchError:
            raise
        except urllib.error.HTTPError as exc:
            raise SearchError(f"Lab request failed with HTTP {exc.code}.") from exc
        except urllib.error.URLError as exc:
            raise SearchError(f"Lab request failed: {exc.reason}") from exc
        except (json.JSONDecodeError, TimeoutError, OSError) as exc:
            raise SearchError(f"Lab search '{name}' failed: {exc}") from exc
        elapsed = time.monotonic() - started_at
        if self.display_results:
            _print_live_search_rows(rows, elapsed)
        return SearchResult(name, spl, earliest, latest, rows)

    def _post_splunkd(self, path: str, data: dict[str, str]) -> dict[str, Any]:
        opener, csrf = self._ensure_session()
        base = self.profile.base_url.rstrip("/")
        clean_path = "/" + path.lstrip("/")
        url = f"{base}/en-US/splunkd/__raw{clean_path}"
        payload = {"output_mode": "json", **data}
        try:
            raw = self._open(
                opener,
                url,
                data=payload,
                headers={"X-Requested-With": "XMLHttpRequest", "X-Splunk-Form-Key": csrf},
            ).decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")[:400] if exc.fp else ""
            raise SearchError(f"Lab Splunk POST {clean_path} failed with HTTP {exc.code}: {detail}") from exc
        except urllib.error.URLError as exc:
            raise SearchError(f"Lab Splunk POST {clean_path} failed: {exc.reason}") from exc
        try:
            parsed = json.loads(raw) if raw.strip() else {}
        except json.JSONDecodeError:
            parsed = {"raw": raw[:1000]}
        return parsed if isinstance(parsed, dict) else {"result": parsed}

    def assign_notable(
        self,
        event_id: str,
        owner: str,
        status: str | None = None,
        comment: str = "",
    ) -> dict[str, Any]:
        return self.update_notable(event_id, owner=owner, status=status, comment=comment)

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
        form = _build_notable_update_form(
            event_id,
            owner=owner,
            status=status,
            urgency=urgency,
            disposition=disposition,
            comment=comment,
        )
        response = self._post_splunkd("/services/notable_update", form)
        if response.get("success") is False:
            raise SearchError(str(response.get("message") or "Splunk notable_update returned success=false."))
        return response

    def get_saved_search(self, search_name: str, app: str = "", owner: str = "") -> dict[str, Any]:
        return _fetch_saved_search_via_spl(self, search_name, app=app, owner=owner)

    def list_assignable_users(self) -> list[dict[str, str]]:
        return _fetch_assignable_users_via_spl(self)

    def update_saved_search(
        self,
        search_name: str,
        owner: str,
        app: str,
        updates: dict[str, str],
    ) -> dict[str, Any]:
        clean_updates = _validate_saved_search_updates(updates)
        ns_owner = urllib.parse.quote(owner.strip() or "nobody", safe="")
        ns_app = urllib.parse.quote(app.strip() or "SplunkEnterpriseSecuritySuite", safe="")
        ns_name = urllib.parse.quote(search_name.strip(), safe="")
        return self._post_splunkd(f"/servicesNS/{ns_owner}/{ns_app}/saved/searches/{ns_name}", clean_updates)


_POWERSHELL_CAC_LOCK = threading.Lock()


class SplunkClient:
    """Bounded, read-only bridge to the CAC-aware PowerShell Cloud ES REST client."""

    def __init__(
        self,
        script: Path = REST_CLIENT,
        max_rows: int = 100,
        display_results: bool = False,
        profile: EnvironmentProfile | None = None,
        username: str | None = None,
    ) -> None:
        if profile and profile.transport == "lab_async_jobs":
            raise TypeError("Use create_splunk_client('lab', ...) for the Lab environment.")
        if not script.is_file():
            raise FileNotFoundError(f"Approved REST client not found: {script}")
        if not 1 <= max_rows <= 10_000:
            raise ValueError("max_rows must be between 1 and 10000")
        self.script = script
        self.max_rows = max_rows
        self.display_results = display_results
        self.profile = profile
        configured_username = (
            username
            or os.environ.get("SPLUNK_CLOUD_USERNAME")
            or os.environ.get("SPLUNK_INVESTIGATOR_CLOUD_USERNAME")
            or os.environ.get("SPLUNK_USER")
            or (profile.default_username if profile else "")
        )
        self.username = configured_username.strip()

    def search(self, name: str, spl: str, earliest: str, latest: str) -> SearchResult:
        if "index=*" in spl.lower().replace(" ", ""):
            raise ValueError("Unbounded index=* searches are prohibited.")
        wrapper = (
            "$ErrorActionPreference='Stop'; "
            "$params = @{ "
            "Search = $env:SPLUNK_INVESTIGATOR_SEARCH; "
            "Earliest = $env:SPLUNK_INVESTIGATOR_EARLIEST; "
            "Latest = $env:SPLUNK_INVESTIGATOR_LATEST; "
            "MaxRows = [int]$env:SPLUNK_INVESTIGATOR_MAX_ROWS; "
            "NoFile = $true "
            "}; "
            "if (-not [string]::IsNullOrWhiteSpace($env:SPLUNK_INVESTIGATOR_USERNAME)) { "
            "$params['Username'] = $env:SPLUNK_INVESTIGATOR_USERNAME "
            "}; "
            "if (-not [string]::IsNullOrWhiteSpace($env:SPLUNK_INVESTIGATOR_BASE_URL)) { "
            "$params['BaseUrl'] = $env:SPLUNK_INVESTIGATOR_BASE_URL "
            "}; "
            "$results = & $env:SPLUNK_INVESTIGATOR_SCRIPT @params; "
            "$json = $results | ConvertTo-Json -Depth 8 -Compress; "
            "if ($null -eq $json) { $json = '[]' }; "
            "$base64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json)); "
            "[Console]::Out.WriteLine('__SPLUNK_INVESTIGATOR_B64__' + $base64)"
        )
        environment = {
            **os.environ,
            "SPLUNK_INVESTIGATOR_SCRIPT": str(self.script),
            "SPLUNK_INVESTIGATOR_SEARCH": spl,
            "SPLUNK_INVESTIGATOR_EARLIEST": earliest,
            "SPLUNK_INVESTIGATOR_LATEST": latest,
            "SPLUNK_INVESTIGATOR_MAX_ROWS": str(self.max_rows),
        }
        if self.username:
            environment["SPLUNK_INVESTIGATOR_USERNAME"] = self.username
        else:
            environment.pop("SPLUNK_INVESTIGATOR_USERNAME", None)
        base_url = (self.profile.base_url if self.profile else "") or os.environ.get("SPLUNK_CLOUD_ES_URL", "").strip()
        if base_url:
            environment["SPLUNK_INVESTIGATOR_BASE_URL"] = base_url
        started_at = time.monotonic()
        if self.display_results:
            target = f"{self.profile.display_name} ({self.profile.base_url})" if self.profile else ""
            _print_live_search_header(name, spl, earliest, latest, self.max_rows, target=target)
        for attempt in range(1, 4):
            try:
                with _POWERSHELL_CAC_LOCK:
                    completed = subprocess.run(
                        ["powershell.exe", "-NonInteractive", "-Command", wrapper],
                        text=True,
                        capture_output=True,
                        encoding="utf-8",
                        errors="replace",
                        env=environment,
                        timeout=SEARCH_TIMEOUT_SECONDS,
                        check=False,
                    )
            except FileNotFoundError as exc:
                raise SearchError(
                    "powershell.exe is not available in this runtime. Live Cloud ES CAC queries require "
                    "Windows PowerShell 5.1 with Invoke-CloudEsSplunkRest.ps1 (or an approved Linux mTLS/APM bridge)."
                ) from exc
            except subprocess.TimeoutExpired as exc:
                raise SearchError(f"Splunk search '{name}' timed out after {SEARCH_TIMEOUT_SECONDS}s.") from exc
            if not completed.returncode:
                break
            message = completed.stderr.strip() or completed.stdout.strip() or "PowerShell invocation failed"
            lower_msg = message.lower()
            is_transient = any(m in lower_msg for m in (
                "could not create ssl/tls secure channel",
                "underlying connection was closed",
                "unexpected error occurred on a receive",
                "unexpected error occurred on a send",
                "forcibly closed by the remote host",
            ))
            if not is_transient or attempt == 3:
                raise SearchError(message)
            print(f"Transient CAC/TLS connection failure; retrying search ({attempt}/3)...", file=sys.stderr, flush=True)
            time.sleep(attempt * 3)
        else:
            raise SearchError(message)
        marker = "__SPLUNK_INVESTIGATOR_B64__"
        encoded = next((line[len(marker):] for line in completed.stdout.splitlines() if line.startswith(marker)), "")
        try:
            payload = base64.b64decode(encoded).decode("utf-8") if encoded else ""
            decoded = json.loads(payload) if payload else []
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise SearchError("REST client returned invalid encoded result data.") from exc
        rows = decoded if isinstance(decoded, list) else [decoded]
        elapsed = time.monotonic() - started_at
        if self.display_results:
            _print_live_search_rows(rows, elapsed)
        return SearchResult(name, spl, earliest, latest, rows)

    @staticmethod
    def _quote(path: Path) -> str:
        return "'" + str(path).replace("'", "''") + "'"

    def _post_splunkd(self, path: str, data: dict[str, str]) -> dict[str, Any]:
        clean_path = "/" + path.lstrip("/")
        wrapper = (
            "$ErrorActionPreference='Stop'; "
            "$params = @{ "
            "RestPostPath = $env:SPLUNK_INVESTIGATOR_POST_PATH; "
            "RestPostBodyJson = $env:SPLUNK_INVESTIGATOR_POST_BODY; "
            "NoFile = $true "
            "}; "
            "if (-not [string]::IsNullOrWhiteSpace($env:SPLUNK_INVESTIGATOR_USERNAME)) { "
            "$params['Username'] = $env:SPLUNK_INVESTIGATOR_USERNAME "
            "}; "
            "if (-not [string]::IsNullOrWhiteSpace($env:SPLUNK_INVESTIGATOR_BASE_URL)) { "
            "$params['BaseUrl'] = $env:SPLUNK_INVESTIGATOR_BASE_URL "
            "}; "
            "$raw = & $env:SPLUNK_INVESTIGATOR_SCRIPT @params; "
            "if ($null -eq $raw) { $raw = '{}' }; "
            "$text = if ($raw -is [string]) { $raw } else { ($raw | Out-String) }; "
            "$base64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($text)); "
            "[Console]::Out.WriteLine('__SPLUNK_INVESTIGATOR_B64__' + $base64)"
        )
        environment = {
            **os.environ,
            "SPLUNK_INVESTIGATOR_SCRIPT": str(self.script),
            "SPLUNK_INVESTIGATOR_POST_PATH": clean_path,
            "SPLUNK_INVESTIGATOR_POST_BODY": json.dumps(data),
        }
        if self.username:
            environment["SPLUNK_INVESTIGATOR_USERNAME"] = self.username
        else:
            environment.pop("SPLUNK_INVESTIGATOR_USERNAME", None)
        base_url = (self.profile.base_url if self.profile else "") or os.environ.get("SPLUNK_CLOUD_ES_URL", "").strip()
        if base_url:
            environment["SPLUNK_INVESTIGATOR_BASE_URL"] = base_url
        transient_markers = (
            "could not create ssl/tls secure channel",
            "underlying connection was closed",
            "unexpected error occurred on a receive",
            "unexpected error occurred on a send",
            "forcibly closed by the remote host",
        )
        completed = None
        for attempt in range(1, 4):
            try:
                with _POWERSHELL_CAC_LOCK:
                    completed = subprocess.run(
                        ["powershell.exe", "-NonInteractive", "-Command", wrapper],
                        text=True,
                        capture_output=True,
                        encoding="utf-8",
                        errors="replace",
                        env=environment,
                        timeout=SEARCH_TIMEOUT_SECONDS,
                        check=False,
                    )
            except FileNotFoundError as exc:
                raise SearchError(
                    "powershell.exe is not available in this runtime. Direct Cloud ES REST writes "
                    "require Windows PowerShell 5.1 with Invoke-CloudEsSplunkRest.ps1 or Python Cloud ES credentials."
                ) from exc
            except subprocess.TimeoutExpired as exc:
                raise SearchError(f"Splunk REST POST {clean_path} timed out after {SEARCH_TIMEOUT_SECONDS}s.") from exc
            if not completed.returncode:
                break
            message = completed.stderr.strip() or completed.stdout.strip() or "PowerShell REST POST failed"
            if not any(m in message.lower() for m in transient_markers) or attempt == 3:
                raise SearchError(message)
            time.sleep(0.5 * attempt)
        marker = "__SPLUNK_INVESTIGATOR_B64__"
        encoded = ""
        for line in completed.stdout.splitlines():
            if line.startswith(marker):
                encoded = line[len(marker):].strip()
        raw = base64.b64decode(encoded).decode("utf-8", errors="replace") if encoded else ""
        try:
            parsed = json.loads(raw) if raw.strip() else {}
        except json.JSONDecodeError:
            parsed = {"raw": raw[:1000]}
        return parsed if isinstance(parsed, dict) else {"result": parsed}

    def assign_notable(
        self,
        event_id: str,
        owner: str,
        status: str | None = None,
        comment: str = "",
    ) -> dict[str, Any]:
        return self.update_notable(event_id, owner=owner, status=status, comment=comment)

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
        form = _build_notable_update_form(
            event_id,
            owner=owner,
            status=status,
            urgency=urgency,
            disposition=disposition,
            comment=comment,
        )
        response = self._post_splunkd("/services/notable_update", form)
        if response.get("success") is False:
            raise SearchError(str(response.get("message") or "Splunk notable_update returned success=false."))
        return response

    def get_saved_search(self, search_name: str, app: str = "", owner: str = "") -> dict[str, Any]:
        return _fetch_saved_search_via_spl(self, search_name, app=app, owner=owner)

    def list_assignable_users(self) -> list[dict[str, str]]:
        return _fetch_assignable_users_via_spl(self)

    def update_saved_search(
        self,
        search_name: str,
        owner: str,
        app: str,
        updates: dict[str, str],
    ) -> dict[str, Any]:
        clean_updates = _validate_saved_search_updates(updates)
        ns_owner = urllib.parse.quote(owner.strip() or "nobody", safe="")
        ns_app = urllib.parse.quote(app.strip() or "SplunkEnterpriseSecuritySuite", safe="")
        ns_name = urllib.parse.quote(search_name.strip(), safe="")
        return self._post_splunkd(f"/servicesNS/{ns_owner}/{ns_app}/saved/searches/{ns_name}", clean_updates)


class CloudEsPythonClient:
    """Cross-platform, read-only Cloud ES REST client using Python urllib.

    Used when a bearer token (``SPLUNK_CLOUD_TOKEN``) or local Splunk
    credentials (``SPLUNK_CLOUD_USERNAME`` / ``SPLUNK_CLOUD_PASSWORD``) are
    configured, so the investigator can run on macOS/Linux as well as Windows.
    The Windows CAC PowerShell bridge remains the default when no Python
    credentials are present.
    """

    def __init__(
        self,
        profile: EnvironmentProfile,
        max_rows: int = 100,
        display_results: bool = False,
        username: str | None = None,
        token: str | None = None,
        password: str | None = None,
    ) -> None:
        if not 1 <= max_rows <= 10_000:
            raise ValueError("max_rows must be between 1 and 10000")
        self.profile = profile
        self.max_rows = max_rows
        self.display_results = display_results
        self.username = (
            username
            or os.environ.get("SPLUNK_CLOUD_USERNAME")
            or os.environ.get("SPLUNK_INVESTIGATOR_CLOUD_USERNAME")
            or os.environ.get("SPLUNK_USER")
            or profile.default_username
        ).strip()
        self.token = (
            token
            or os.environ.get("SPLUNK_CLOUD_TOKEN")
            or os.environ.get("SPLUNK_TOKEN")
            or ""
        ).strip()
        self.password = (
            password
            or os.environ.get("SPLUNK_CLOUD_PASSWORD")
            or os.environ.get("SPLUNK_INVESTIGATOR_CLOUD_PASSWORD")
            or os.environ.get("SPLUNK_PASSWORD")
            or ""
        )
        self.timeout = int(os.environ.get("SPLUNK_INVESTIGATOR_SEARCH_TIMEOUT", str(SEARCH_TIMEOUT_SECONDS)))

    def _endpoint(self) -> str:
        override = os.environ.get("SPLUNK_CLOUD_SEARCH_URL", "").strip()
        if override:
            return override
        base = self.profile.base_url.rstrip("/")
        namespace = os.environ.get("SPLUNK_CLOUD_NAMESPACE", "SplunkEnterpriseSecuritySuite").strip() or "SplunkEnterpriseSecuritySuite"
        return f"{base}/servicesNS/{urllib.parse.quote(self.username)}/{namespace}/search/jobs/export"

    def _headers(self) -> dict[str, str]:
        headers = {"User-Agent": "splunk_helpers-Splunk-Investigator/2.0"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        elif self.username and self.password:
            raw = base64.b64encode(f"{self.username}:{self.password}".encode("utf-8")).decode("ascii")
            headers["Authorization"] = f"Basic {raw}"
        else:
            raise SearchError(
                "Cloud ES Python transport requires SPLUNK_CLOUD_TOKEN or "
                "SPLUNK_CLOUD_USERNAME + SPLUNK_CLOUD_PASSWORD."
            )
        return headers

    def search(self, name: str, spl: str, earliest: str, latest: str) -> SearchResult:
        if "index=*" in spl.lower().replace(" ", ""):
            raise ValueError("Unbounded index=* searches are prohibited.")
        started_at = time.monotonic()
        if self.display_results:
            target = f"{self.profile.display_name} ({self.profile.base_url})"
            _print_live_search_header(name, spl, earliest, latest, self.max_rows, target=target)
        data = urllib.parse.urlencode({
            "search": spl,
            "earliest_time": earliest,
            "latest_time": latest,
            "output_mode": "json",
            "count": str(self.max_rows),
            "exec_mode": "oneshot",
        }).encode("utf-8")
        headers = {
            **self._headers(),
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
        }
        request = urllib.request.Request(self._endpoint(), data=data, headers=headers, method="POST")
        handlers: list[urllib.request.BaseHandler] = []
        if self.profile.base_url.lower().startswith("https://"):
            ssl_ctx = ssl.create_default_context() if self.profile.verify_tls else ssl._create_unverified_context()
            handlers.append(urllib.request.HTTPSHandler(context=ssl_ctx))
        opener = urllib.request.build_opener(*handlers)
        try:
            with opener.open(request, timeout=self.timeout) as response:
                raw = response.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")[:300] if exc.fp else ""
            raise SearchError(f"Cloud ES search '{name}' failed with HTTP {exc.code}: {detail}") from exc
        except urllib.error.URLError as exc:
            raise SearchError(f"Cloud ES search '{name}' failed: {exc.reason}") from exc
        except TimeoutError as exc:
            raise SearchError(f"Splunk search '{name}' timed out after {self.timeout}s.") from exc
        rows: list[dict[str, Any]] = []
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, dict):
            if isinstance(parsed.get("results"), list):
                rows = [row for row in parsed["results"] if isinstance(row, dict)]
            elif isinstance(parsed.get("result"), dict):
                rows = [parsed["result"]]
        elif isinstance(parsed, list):
            rows = [row for row in parsed if isinstance(row, dict)]
        if not rows and raw.strip():
            for line in raw.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    item = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(item, dict) and isinstance(item.get("result"), dict):
                    rows.append(item["result"])
        rows = rows[: self.max_rows]
        elapsed = time.monotonic() - started_at
        if self.display_results:
            _print_live_search_rows(rows, elapsed)
        return SearchResult(name, spl, earliest, latest, rows)

    def _post_splunkd(self, path: str, data: dict[str, str]) -> dict[str, Any]:
        base = self.profile.base_url.rstrip("/")
        clean_path = "/" + path.lstrip("/")
        url = f"{base}{clean_path}"
        encoded = urllib.parse.urlencode({"output_mode": "json", **data}).encode("utf-8")
        headers = {
            **self._headers(),
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
        }
        request = urllib.request.Request(url, data=encoded, headers=headers, method="POST")
        handlers: list[urllib.request.BaseHandler] = []
        if self.profile.base_url.lower().startswith("https://"):
            ssl_ctx = ssl.create_default_context() if self.profile.verify_tls else ssl._create_unverified_context()
            handlers.append(urllib.request.HTTPSHandler(context=ssl_ctx))
        opener = urllib.request.build_opener(*handlers)
        try:
            with opener.open(request, timeout=self.timeout) as response:
                raw = response.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")[:400] if exc.fp else ""
            raise SearchError(f"Cloud ES POST {clean_path} failed with HTTP {exc.code}: {detail}") from exc
        except urllib.error.URLError as exc:
            raise SearchError(f"Cloud ES POST {clean_path} failed: {exc.reason}") from exc
        except TimeoutError as exc:
            raise SearchError(f"Cloud ES POST {clean_path} timed out after {self.timeout}s.") from exc
        try:
            parsed = json.loads(raw) if raw.strip() else {}
        except json.JSONDecodeError:
            parsed = {"raw": raw[:1000]}
        return parsed if isinstance(parsed, dict) else {"result": parsed}

    def assign_notable(
        self,
        event_id: str,
        owner: str,
        status: str | None = None,
        comment: str = "",
    ) -> dict[str, Any]:
        return self.update_notable(event_id, owner=owner, status=status, comment=comment)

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
        form = _build_notable_update_form(
            event_id,
            owner=owner,
            status=status,
            urgency=urgency,
            disposition=disposition,
            comment=comment,
        )
        response = self._post_splunkd("/services/notable_update", form)
        if response.get("success") is False:
            raise SearchError(str(response.get("message") or "Splunk notable_update returned success=false."))
        return response

    def get_saved_search(self, search_name: str, app: str = "", owner: str = "") -> dict[str, Any]:
        return _fetch_saved_search_via_spl(self, search_name, app=app, owner=owner)

    def list_assignable_users(self) -> list[dict[str, str]]:
        return _fetch_assignable_users_via_spl(self)

    def update_saved_search(
        self,
        search_name: str,
        owner: str,
        app: str,
        updates: dict[str, str],
    ) -> dict[str, Any]:
        clean_updates = _validate_saved_search_updates(updates)
        ns_owner = urllib.parse.quote(owner.strip() or "nobody", safe="")
        ns_app = urllib.parse.quote(app.strip() or "SplunkEnterpriseSecuritySuite", safe="")
        ns_name = urllib.parse.quote(search_name.strip(), safe="")
        return self._post_splunkd(f"/servicesNS/{ns_owner}/{ns_app}/saved/searches/{ns_name}", clean_updates)


def cloud_es_python_configured() -> bool:
    """True when the cross-platform Python Cloud ES transport has credentials."""
    token = os.environ.get("SPLUNK_CLOUD_TOKEN") or os.environ.get("SPLUNK_TOKEN")
    username = os.environ.get("SPLUNK_CLOUD_USERNAME") or os.environ.get("SPLUNK_USER")
    password = os.environ.get("SPLUNK_CLOUD_PASSWORD") or os.environ.get("SPLUNK_PASSWORD")
    return bool(token or (username and password))


class LocalSplunkClient:
    """No-network client used when the analyst selects Local only (no Splunk)."""

    def __init__(
        self,
        profile: EnvironmentProfile | None = None,
        max_rows: int = 100,
        display_results: bool = False,
    ) -> None:
        self.profile = profile
        self.max_rows = max_rows
        self.display_results = display_results

    def search(self, name: str, spl: str, earliest: str, latest: str) -> SearchResult:
        raise SearchError(
            "Splunk is not selected. Switch the Target dropdown to Lab Splunk "
            "(splunk-lab) or Enterprise Cloud ES (cloudes) before running Splunk searches."
        )

    def assign_notable(
        self,
        event_id: str,
        owner: str,
        status: str | None = None,
        comment: str = "",
    ) -> dict[str, Any]:
        raise SearchError("Assigning notables requires a connected Splunk environment (lab or cloud-es).")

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
        raise SearchError("Updating notables requires a connected Splunk environment (lab or cloud-es).")

    def get_saved_search(self, search_name: str, app: str = "", owner: str = "") -> dict[str, Any]:
        raise SearchError("Reading saved searches requires a connected Splunk environment (lab or cloud-es).")

    def list_assignable_users(self) -> list[dict[str, str]]:
        return []

    def update_saved_search(
        self,
        search_name: str,
        owner: str,
        app: str,
        updates: dict[str, str],
    ) -> dict[str, Any]:
        raise SearchError("Updating saved searches requires a connected Splunk environment (lab or cloud-es).")


ALLOWED_SAVED_SEARCH_UPDATE_FIELDS = frozenset({
    "search",
    "action.notable.param.drilldown_search",
    "action.notable.param.drilldown_searches",
    "action.notable.param.drilldown_earliest_offset",
    "action.notable.param.drilldown_latest_offset",
})


def _escape_spl_string(value: str) -> str:
    return (value or "").replace("\\", "\\\\").replace('"', '\\"')


NOTABLE_STATUS_MAP: dict[str, str] = {
    "new": "1",
    "in progress": "2",
    "pending": "3",
    "resolved": "4",
    "closed": "5",
}

NOTABLE_DISPOSITION_MAP: dict[str, str] = {
    "true positive - suspicious activity": "disposition:1",
    "benign positive - suspicious but expected": "disposition:2",
    "false positive - incorrect analytic logic": "disposition:3",
    "false positive - inaccurate data": "disposition:4",
    "other": "disposition:5",
    "undetermined": "disposition:6",
}

VALID_NOTABLE_URGENCIES = frozenset({"informational", "low", "medium", "high", "critical"})


def _normalize_notable_status(status: str) -> str:
    raw = (status or "").strip()
    if raw in {"1", "2", "3", "4", "5"}:
        return raw
    mapped = NOTABLE_STATUS_MAP.get(raw.lower())
    if mapped:
        return mapped
    raise ValueError(f"Unsupported notable status '{raw}'. Use 1-5 or New/In Progress/Pending/Resolved/Closed.")


def _normalize_notable_disposition(disposition: str) -> str:
    raw = (disposition or "").strip()
    if raw.lower().startswith("disposition:"):
        return raw
    mapped = NOTABLE_DISPOSITION_MAP.get(raw.lower())
    if mapped:
        return mapped
    raise ValueError(f"Unsupported notable disposition '{raw}'.")


def _build_notable_update_form(
    event_id: str,
    owner: str | None = None,
    status: str | None = None,
    urgency: str | None = None,
    disposition: str | None = None,
    comment: str | None = None,
) -> dict[str, str]:
    clean_event_id = (event_id or "").strip()
    if not clean_event_id:
        raise ValueError("event_id is required to update a notable.")
    form: dict[str, str] = {"ruleUIDs": clean_event_id}
    if owner is not None and owner.strip():
        form["newOwner"] = owner.strip()
    if status is not None and str(status).strip():
        form["status"] = _normalize_notable_status(str(status))
    if urgency is not None and str(urgency).strip():
        clean_urgency = str(urgency).strip().lower()
        if clean_urgency not in VALID_NOTABLE_URGENCIES:
            raise ValueError(f"Unsupported notable urgency '{urgency}'.")
        form["urgency"] = clean_urgency
    if disposition is not None and str(disposition).strip():
        form["disposition"] = _normalize_notable_disposition(str(disposition))
    if comment is not None and str(comment).strip():
        form["comment"] = str(comment).strip()
    if len(form) == 1:
        raise ValueError("At least one field (owner, status, urgency, disposition, or comment) must be provided.")
    return form


def _validate_saved_search_updates(updates: dict[str, str]) -> dict[str, str]:
    if not isinstance(updates, dict) or not updates:
        raise ValueError("At least one saved search field must be provided for update.")
    cleaned: dict[str, str] = {}
    for key, value in updates.items():
        if key not in ALLOWED_SAVED_SEARCH_UPDATE_FIELDS:
            raise ValueError(f"Field '{key}' is not permitted for saved-search update.")
        text = "" if value is None else str(value)
        if key == "search" and not text.strip():
            raise ValueError("Correlation search SPL ('search') cannot be empty.")
        cleaned[key] = text
    return cleaned


def _fetch_saved_search_via_spl(
    client: SplunkClient | RdteSplunkClient | CloudEsPythonClient,
    search_name: str,
    app: str = "",
    owner: str = "",
) -> dict[str, Any]:
    clean_name = (search_name or "").strip()
    if not clean_name:
        raise ValueError("search_name is required.")
    title_filter = f'title="{_escape_spl_string(clean_name)}"'
    # Try progressively broader filters because Splunk REST sometimes returns
    # eai:acl.owner values (e.g. display names or "nobody") that don't round-trip
    # cleanly through a strict `where eai:acl.owner="..."` predicate.
    attempts: list[list[str]] = []
    if app.strip() and owner.strip():
        attempts.append([title_filter, f'eai:acl.app="{_escape_spl_string(app.strip())}"', f'eai:acl.owner="{_escape_spl_string(owner.strip())}"'])
    if app.strip():
        attempts.append([title_filter, f'eai:acl.app="{_escape_spl_string(app.strip())}"'])
    attempts.append([title_filter])

    row: dict[str, Any] | None = None
    for filters in attempts:
        where_clause = " AND ".join(filters)
        spl = (
            "| rest /servicesNS/-/-/saved/searches splunk_server=local "
            f"| where {where_clause} "
            "| table title eai:acl.app eai:acl.owner eai:acl.sharing is_scheduled action.notable search "
            "action.notable.param.drilldown_search action.notable.param.drilldown_searches "
            "action.notable.param.drilldown_earliest_offset action.notable.param.drilldown_latest_offset "
            "updated description disabled"
        )
        res = client.search("fetch-saved-search-definition", spl, "-1h", "now")
        if res.rows:
            # Prefer real ES correlation Alerts (action.notable=1, scheduled,
            # app/global shared, owner=nobody) over any Report / private copy.
            def _rank(r: dict[str, Any]) -> tuple[int, int, int, int, str]:
                is_notable = str(r.get("action.notable") or "").strip().lower() in {"1", "true", "yes"}
                is_sched = str(r.get("is_scheduled") or "").strip().lower() in {"1", "true", "yes"}
                sharing = str(r.get("eai:acl.sharing") or "").strip().lower()
                own = str(r.get("eai:acl.owner") or "").strip().lower()
                app_name = str(r.get("eai:acl.app") or "").strip().lower()
                notable_score = 0 if is_notable else 1
                sched_score = 0 if is_sched else 1
                sharing_score = 0 if sharing in {"global", "app"} else 1
                owner_score = 0 if own == "nobody" else 1
                app_score = 0 if app_name == "splunkenterprisesecuritysuite" else 1
                return (notable_score, sched_score, sharing_score + app_score, owner_score, str(r.get("updated") or ""))

            ranked = sorted(res.rows, key=_rank)
            row = ranked[0]
            match_count = len(res.rows)
            other_copies = [
                f"{r.get('eai:acl.owner')}/{r.get('eai:acl.app')} ({r.get('eai:acl.sharing') or 'unknown'})"
                for r in ranked[1:5]
            ]
            break
    if row is None:
        raise SearchError(f"Saved search '{clean_name}' was not found via Splunk REST.")
    sharing_val = str(row.get("eai:acl.sharing") or "").strip().lower()
    is_notable_alert = str(row.get("action.notable") or "").strip().lower() in {"1", "true", "yes"}
    is_scheduled_val = str(row.get("is_scheduled") or "").strip().lower() in {"1", "true", "yes"}
    singular_dd = str(row.get("action.notable.param.drilldown_search") or "").strip()
    raw_plural = str(row.get("action.notable.param.drilldown_searches") or "").strip()
    plural_list: list[dict[str, Any]] = []
    if raw_plural:
        try:
            parsed = json.loads(raw_plural)
            if isinstance(parsed, list):
                plural_list = [item for item in parsed if isinstance(item, dict)]
        except json.JSONDecodeError:
            plural_list = []
    effective_dd = singular_dd
    if not effective_dd and plural_list:
        effective_dd = str(plural_list[0].get("search") or "").strip()
    return {
        "title": str(row.get("title") or clean_name),
        "app": str(row.get("eai:acl.app") or app or "SplunkEnterpriseSecuritySuite"),
        "owner": str(row.get("eai:acl.owner") or owner or "nobody"),
        "sharing": sharing_val,
        "is_notable_alert": is_notable_alert,
        "is_scheduled": is_scheduled_val,
        "match_count": match_count,
        "other_copies": other_copies,
        "search": str(row.get("search") or ""),
        "drilldown_search": singular_dd,
        "drilldown_searches_raw": raw_plural,
        "drilldown_searches": plural_list,
        "effective_drilldown_search": effective_dd,
        "drilldown_earliest_offset": str(row.get("action.notable.param.drilldown_earliest_offset") or ""),
        "drilldown_latest_offset": str(row.get("action.notable.param.drilldown_latest_offset") or ""),
        "updated": str(row.get("updated") or ""),
        "description": str(row.get("description") or ""),
        "disabled": str(row.get("disabled") or ""),
        "drilldown_mode": "plural" if (not singular_dd and plural_list) else "singular",
    }


def _parse_owner_rows(rows: list[dict[str, Any]]) -> list[dict[str, str]]:
    users: list[dict[str, str]] = []
    seen: set[str] = set()
    for row in rows:
        username = str(
            row.get("title")
            or row.get("owner")
            or row.get("name")
            or row.get("value")
            or ""
        ).strip()
        if not username or username.lower() == "unassigned" or username in seen:
            continue
        seen.add(username)
        realname = str(row.get("realname") or row.get("label") or "").strip()
        label = (
            f"{realname} ({username})"
            if realname and realname.lower() != username.lower()
            else (realname or username)
        )
        users.append({
            "username": username,
            "realname": realname or username,
            "label": label,
        })
    users.sort(key=lambda u: (u["realname"].lower(), u["username"].lower()))
    return users


def _fetch_assignable_users_via_spl(
    client: SplunkClient | RdteSplunkClient | CloudEsPythonClient,
) -> list[dict[str, str]]:
    """Return assignable Splunk ES notable owners as [{username, realname, label}].

    Tries in order:
      1. ``/services/notable_owners`` — the ES Incident Review endpoint (returns
         all assignable users even without admin ``list_users`` capability).
      2. ``/services/authentication/users`` — standard Splunk users list.
      3. Distinct owners seen in recent ``notable`` events as a guaranteed fallback
         when the API auth account can only see itself.
    """
    candidates = [
        (
            "fetch-es-notable-owners",
            "| rest /services/notable_owners splunk_server=local | table title realname label name owner value",
            "-1h",
        ),
        (
            "fetch-assignable-users",
            "| rest /services/authentication/users splunk_server=local | table title realname | dedup title | sort realname title",
            "-1h",
        ),
    ]
    best: list[dict[str, str]] = []
    for search_name, spl, earliest in candidates:
        try:
            res = client.search(search_name, spl, earliest, "now")
            parsed = _parse_owner_rows(res.rows)
            if len(parsed) > len(best):
                best = parsed
            if len(best) > 1:
                return best
        except Exception:
            continue
    # Fallback: merge owners observed on recent notable events so non-admin API
    # accounts still show the real SOC team instead of only themselves (e.g. socjs).
    try:
        res = client.search(
            "fetch-recent-notable-owners",
            '`notable` | search owner=* | stats count by owner | where owner!="" AND lower(owner)!="unassigned" | sort owner',
            "-30d",
            "now",
        )
        merged = {u["username"].lower(): u for u in best}
        for u in _parse_owner_rows(res.rows):
            merged.setdefault(u["username"].lower(), u)
        best = sorted(merged.values(), key=lambda u: (u["realname"].lower(), u["username"].lower()))
    except Exception:
        pass
    return best


def create_splunk_client(
    environment: str | None = None,
    max_rows: int = 100,
    display_results: bool = False,
) -> SplunkClient | RdteSplunkClient | LocalSplunkClient:
    profile = load_environment_profile(environment)
    if profile.transport in {"none", "local", ""}:
        return LocalSplunkClient(profile, max_rows=max_rows, display_results=display_results)
    if profile.transport == "lab_async_jobs":
        return RdteSplunkClient(profile, max_rows=max_rows, display_results=display_results)
    if profile.transport == "powershell_cloud_es":
        transport = os.environ.get("SPLUNK_INVESTIGATOR_CLOUD_TRANSPORT", "").strip().lower()
        if transport == "python" or (cloud_es_python_configured() and (os.name != "nt" or transport == "python")):
            return CloudEsPythonClient(profile, max_rows=max_rows, display_results=display_results)
    return SplunkClient(script=profile.rest_client, max_rows=max_rows, display_results=display_results, profile=profile)


def notable_menu(client: SplunkClient | RdteSplunkClient) -> dict[str, Any]:
    """List recent notables, deduplicated to the analyst-facing alert entities."""
    result = client.search(
        "live-open-notables",
        '`notable` '
        '| search NOT `suppression` '
        '| where status_label IN ("New", "In Progress") '
        '| table _time event_id rule_name rule_title title search_name description rule_description status status_label owner urgency host orig_host src src_host dest dest_host dvc user process_name alert_destination destinationips orig_sid drilldown_search drilldown_earliest drilldown_latest drilldown_url '
        '| sort 0 - _time '
        '| head 100',
        "-7d",
        "now",
    )
    if not result.rows:
        raise RuntimeError("No live New or In Progress notables are accessible through Incident Review.")
    print("\nLive New/In Progress Incident Review notables:", flush=True)
    for position, row in enumerate(result.rows, start=1):
        title = notable_display_title(row)
        entity = normalized_notable_entities(row)
        host = entity["affected_host"] or "-"
        suffix = " (inferred)" if entity["affected_host_source"] == "description" else ""
        print(f"  {position}. {row.get('_time', '-')}: {title} [affected host: {host}{suffix}]", flush=True)
    selected = input("Select notable number: ").strip()
    if not selected.isdigit() or not 1 <= int(selected) <= len(result.rows):
        raise ValueError("Select one of the displayed notable numbers.")
    return result.rows[int(selected) - 1]


def resolve_raw_notable(client: SplunkClient | RdteSplunkClient, notable: dict[str, Any]) -> dict[str, Any]:
    """Recover drilldown fields from the raw notable event using time and rule name."""
    timestamp = first_value(notable, "_time")
    rule_name = first_value(notable, "rule_name")
    if not timestamp or not rule_name:
        return notable
    event_time = parse_timestamp(timestamp)
    earliest = (event_time - timedelta(seconds=5)).isoformat(timespec="seconds")
    latest = (event_time + timedelta(seconds=5)).isoformat(timespec="seconds")
    result = client.search(
        "selected-notable-details",
        f'index=notable search_name="*{rule_name}*" '
        '| table _time search_name src_host host user dest_ip destinationips alert_destination orig_sid',
        earliest,
        latest,
    )
    if not result.rows:
        return notable
    raw = result.rows[0]
    return {**notable, **{key: value for key, value in raw.items() if str(value).strip()}}


def playbook_root() -> Path:
    """Return the configured catalog root.

    Cloud ES keeps its strict, checked-in catalog. Lab additionally uses a
    local starter catalog beneath the investigator package so a new environment
    can be developed without importing the Cloud ES/Identity catalog.
    """
    override = os.environ.get("SPLUNK_INVESTIGATOR_PLAYBOOK_ROOT", "").strip()
    return Path(override).resolve() if override else PLAYBOOKS


def _playbook_roots() -> list[Path]:
    roots = [playbook_root()]
    if active_environment() == "lab" and LAB_STARTER_ROOT not in roots:
        roots.append(LAB_STARTER_ROOT)
    return [root for root in roots if root.is_dir()]


def discover_playbooks() -> list[Path]:
    discovered: list[Path] = []
    for root in _playbook_roots():
        for dirpath, dirnames, _ in os.walk(root):
            dirnames[:] = sorted(name for name in dirnames if name not in PLAYBOOK_SKIP_DIRS)
            current = Path(dirpath)
            if current != root:
                discovered.append(current)
    return discovered


def slugify_rule_title(title: str) -> str:
    """Convert a Correlation Search title into a standardized playbook slug."""
    cleaned = re.sub(r"(?i)\s*-\s*rule\s*$", "", (title or "").strip())
    cleaned = re.sub(r"[^a-z0-9]+", "-", cleaned.lower()).strip("-")
    return cleaned or "new-correlation-search"


def _starter_slug(value: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")
    return (slug[:80] or "new-correlation-search")


def _contract_slug(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", (value or "").lower()).strip("-")[:80] or "new-correlation-search"


def _generated_contract_folder(search_name: str) -> Path:
    """Prefer the rule's existing advisory folder; otherwise use the catalog's generated area."""
    normalized = re.sub(r"[^a-z0-9]+", " ", (search_name or "").lower()).strip()
    rule_slug = slugify_rule_title(search_name)
    if normalized:
        matches = []
        wanted = set(normalized.split())
        for folder in discover_playbooks():
            if folder.name.lower() == rule_slug:
                return folder
            folder_normalized = re.sub(r"[^a-z0-9]+", " ", folder.name.lower()).strip()
            if folder_normalized == normalized:
                return folder
            tokens = set(folder_normalized.split())
            if wanted and len(wanted & tokens) / len(wanted) >= 0.80:
                matches.append((len(wanted & tokens), folder))
        if matches:
            return max(matches, key=lambda item: item[0])[1]
    return playbook_root() / "_Generated Playbooks" / slugify_rule_title(search_name)


def render_standardized_runbook(
    search_name: str,
    saved_search: str = "",
    schedule_context: str = "",
    drilldown_search: str = "",
) -> str:
    """Render the standardized 6-section <slug>.txt runbook matching splunk-playbooks."""
    banner = "=" * 78
    iso_date = datetime.now().date().isoformat()
    spl_block = (saved_search or "").strip() or "[none provided]"
    drilldown_block = (drilldown_search or "").strip() or "[none configured]"
    sched = (schedule_context or "").strip() or "Confirm from saved search metadata"
    sections = [
        (
            "1. HEADER & METADATA",
            f"Correlation Search Name: {search_name}\n"
            f"Last Updated:            {iso_date}\n"
            f"Schedule Context:        {sched}",
        ),
        (
            "2. RULE INTENT",
            "[TODO: Summarize detection intent in 2-3 sentences during initial triage.]",
        ),
        (
            "3. CORRELATION SEARCH SPL (CURRENT)",
            f"{spl_block}\n\nTuning Applied:\n"
            "- [TODO: Document active exclusions, lookup filters, or threshold adjustments applied to this rule.]",
        ),
        (
            "4. DRILL-DOWN SEARCH LOGIC",
            f"{drilldown_block}\n\nHow to Read the Drill-Down Output (Analyst Checklist):\n"
            "- [TODO: List the key fields to inspect first, what benign baselines look like, and what indicators escalate triage.]",
        ),
        (
            "5. STANDARDIZED INVESTIGATION SPLS",
            "[TODO: Add standardized investigation SPL queries after initial triage.]\n\n"
            "Mandatory SPL Guardrails:\n"
            "- Use parameterized placeholders only (e.g., <host>, <user>, <src_ip>, <earliest>, <latest>); "
            "never embed real hostnames, IPs, or usernames from triage cases.\n"
            "- Never use unbounded `index=*`; always scope explicit approved indexes or macros with tight time bounds.\n"
            "- Never place nullable fields in `stats ... by` without `fillnull` / `coalesce` so matching rows are not silently dropped.\n"
            "- Keep every query single-page aggregated (`stats` / `tstats` + `| head 20`).\n\n"
            "Query Template:\n"
            "### Query 1: <Short Descriptive Name>\n"
            "```spl\n"
            "<parameterized single-page stats/tstats SPL | head 20>\n"
            "```\n"
            "**Why This Query Was Chosen:** [TODO: Explain what evidence pillar this query verifies.]\n"
            "**AI Decision Logic:** [TODO: Define exact signal-to-verdict branching for True Positive, Benign Positive, or escalation.]",
        ),
        (
            "6. VERDICT MATRIX & KNOWN BENIGN PRECEDENTS",
            "| Verdict | Splunk ES Status | Splunk ES Disposition | Tune Rule? | Criteria |\n"
            "| --- | --- | --- | --- | --- |\n"
            "| True Positive | In Progress / Resolved | True Positive - Suspicious Activity | No | [TODO: Define corroborated malicious evidence criteria.] |\n"
            "| Benign Positive | Resolved | Benign Positive - Suspicious But Expected | Optional | [TODO: Define authorized admin/automation activity criteria.] |\n"
            "| False Positive (Logic) | Closed | False Positive - Incorrect Analytic Logic | Yes | [TODO: Define analytic bug, missing exclusion, or parsing flaw criteria.] |\n"
            "| False Positive (Data) | Closed | False Positive - Inaccurate Data | Yes | [TODO: Define telemetry corruption, logging misfire, or upstream feed error criteria.] |\n\n"
            "Known Benign / Misfire Precedents:\n"
            "- [TODO: Record anonymized recurring benign patterns and tuning precedents (never real hostnames, IPs, or usernames).]",
        ),
    ]
    return "\n".join(f"{banner}\n{title}\n{banner}\n{body}\n" for title, body in sections)


BASELINES_DIR = HERE / "baselines"


def _copy_baseline_docs(folder: Path) -> None:
    if not BASELINES_DIR.is_dir():
        return
    for src in BASELINES_DIR.glob("*.txt"):
        dst = folder / src.name
        if not dst.is_file():
            shutil.copy2(src, dst)


def ensure_generated_playbook(
    search_name: str,
    saved_search: str = "",
    schedule_context: str = "",
    drilldown_search: str = "",
) -> Path:
    """Create a conservative local contract and <slug>.txt runbook for a correlation search.

    This writes only local files beneath the configured playbook root.  It never
    alters Splunk.  Named indexes are extracted from the correlation SPL; the
    generated evidence pack contains the original search only after rejecting
    side-effect commands and wildcard indexes.
    """
    name = (search_name or "New Correlation Search").strip()
    folder = _generated_contract_folder(name)
    rule_slug = slugify_rule_title(name)
    runbook_path = folder / f"{rule_slug}.txt"
    contract = folder / "playbook.json"
    if contract.is_file():
        _copy_baseline_docs(folder)
        if not runbook_path.is_file():
            runbook_path.write_text(
                render_standardized_runbook(name, saved_search, schedule_context, drilldown_search),
                encoding="utf-8",
            )
        return contract
    source = (saved_search or "").strip()
    blocked = ("collect", "outputlookup", "outputcsv", "delete", "sendemail", "script", "run", "map")
    indexes = sorted({item for item in re.findall(r"\bindex\s*=\s*[\"']?([A-Za-z0-9_.-]+)", source, re.I) if item != "*"}, key=str.lower)
    unsafe = "index=*" in source.lower().replace(" ", "") or any(
        re.search(rf"(?:^|\|)\s*{re.escape(command)}\b", source, re.I) for command in blocked
    )
    allowed_indexes = list(dict.fromkeys(["notable", *indexes]))
    if not indexes:
        allowed_indexes.extend(["Windows", "nix"])
    initial_queries = [{
        "name": "generated_rule_history",
        "purpose": "Rule-health history for this selected correlation search",
        "spl": f"index=notable search_name={json.dumps(name)} | stats count earliest(_time) as first_seen latest(_time) as last_seen values(dest) as destinations values(src_host) as source_hosts",
        "earliest": "-30d", "latest": "now",
    }]
    if source and indexes and not unsafe:
        initial_queries.append({
            "name": "generated_trigger_corroboration",
            "purpose": "Recover bounded triggering telemetry using the saved correlation search SPL",
            "spl": source,
            "earliest": "-24h", "latest": "now",
        })
    initial_queries.append({
        "name": "generated_prior_closures",
        "purpose": "Recent closed/resolved notables and analyst closure comments for this rule",
        "spl": (
            f'index=notable search_name={json.dumps(name)} '
            '| where status_label IN ("Resolved", "Closed") '
            '| table _time status_label disposition_label comment owner dest src_host src_ip user '
            '| sort 0 - _time | head 10'
        ),
        "earliest": "-30d", "latest": "now",
    })
    folder.mkdir(parents=True, exist_ok=True)
    data = {
        "playbook_id": f"generated_{_contract_slug(name).replace('-', '_')}",
        "match_rules": [name],
        "entity_mapping": {
            "affected_host_fields": ["src_host", "orig_host", "dest", "dest_host", "host", "dvc", "src"],
            "destination_fields": ["alert_destination", "destinationips", "dest_ip", "dest", "title"],
        },
        "allowed_indexes": allowed_indexes,
        "allowed_lookups": ["dns_resolution_map_v2.csv", "high_risk_hosts.csv", "AWSmos.csv"],
        "rule_schedule_context": schedule_context or "Generated locally from the selected Splunk correlation search. Confirm schedule and entity mappings from Turn-0 metadata.",
        "max_auto_queries": 8,
        "max_rows_per_query": 200,
        "initial_queries": initial_queries,
        "required_questions": [
            "What raw telemetry caused this correlation search to fire?",
            "Which host, user, process, command, or destination entities are present?",
            "Is the activity prevalent or expected in the environment?",
            "What evidence supports the recommended disposition?",
        ],
        "conclusion_criteria": "A generated local contract is read-only. Conclude only from recovered evidence; use Inconclusive when trigger telemetry or entity context is unavailable.",
        "generated": True,
        "generation_source": "local saved-search metadata and selected notable; not a Splunk modification",
    }
    contract.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    _copy_baseline_docs(folder)
    if not runbook_path.is_file():
        runbook_path.write_text(
            render_standardized_runbook(name, saved_search, schedule_context, drilldown_search),
            encoding="utf-8",
        )
    return contract


def ensure_lab_starter_playbook(search_name: str) -> Path:
    """Create a conservative starter contract for an Lab correlation search.

    This is deliberately Lab-only. It creates a development scaffold, not a
    claim that the analytic is production-ready. The generated searches are
    read-only, bounded, and limited to the named ``notable``/``Windows``
    indexes; analysts are expected to refine and validate them in the new
    environment before relying on the playbook.
    """
    if active_environment() != "lab":
        raise RuntimeError("Starter playbook generation is available only for the lab environment.")
    name = (search_name or "Lab New Correlation Search").strip()
    folder = LAB_STARTER_ROOT / f"Generated - {_starter_slug(name)}"
    contract = folder / "playbook.json"
    if contract.is_file():
        return contract
    folder.mkdir(parents=True, exist_ok=True)
    escaped_name = json.dumps(name)[1:-1]
    data = {
        "playbook_id": f"lab_{_starter_slug(name).replace('-', '_')}",
        "match_rules": [name],
        "entity_mapping": {
            "affected_host_fields": ["src_host", "orig_host", "src", "host", "dest_host", "dvc"],
            "destination_fields": ["alert_destination", "destinationips", "dest_ip", "dest", "title"]
        },
        "allowed_indexes": ["notable", "Windows"],
        "allowed_lookups": [],
        "rule_schedule_context": "Lab starter contract generated locally. Confirm the correlation search schedule, triggering window, data model, and field mappings with the Lab analytic owner.",
        "max_auto_queries": 8,
        "max_rows_per_query": 200,
        "initial_queries": [
            {
                "name": "starter_rule_history",
                "purpose": "Confirm rule presence and basic firing history",
                "spl": f"index=notable search_name=\"{escaped_name}\" | stats count dc(host) as host_count earliest(_time) as first_seen latest(_time) as last_seen",
                "earliest": "-30d",
                "latest": "now"
            },
            {
                "name": "starter_windows_context",
                "purpose": "Collect bounded endpoint context for the affected host",
                "spl": "index=Windows host=\"{host}\" | head 200 | table _time host sourcetype EventCode User Image ParentImage CommandLine DestinationIp DestinationHostname",
                "earliest": "-24h",
                "latest": "now"
            }
        ],
        "required_questions": [
            "What telemetry and fields does this Lab correlation search actually produce?",
            "What process, user, host, and destination entities are supported by the alert?",
            "What bounded follow-up searches distinguish suspicious activity from expected behavior?",
            "Which tuning and validation evidence is required before production use?"
        ],
        "conclusion_criteria": "Starter only: conclude with Inconclusive unless the available Lab evidence answers the required questions; do not treat this generated scaffold as production validated."
    }
    contract.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    (folder / "README.md").write_text(
        f"# Lab Starter Playbook: {name}\n\n"
        "This scaffold was generated automatically for the new Lab environment. "
        "Review and refine `playbook.json` with the analytic owner before operational use. "
        "It is read-only and intentionally conservative.\n",
        encoding="utf-8",
    )
    return contract


def registered_contracts() -> list[dict[str, Any]]:
    """Return metadata for every discovered executable playbook.json contract."""
    contracts: list[dict[str, Any]] = []
    for folder in discover_playbooks():
        contract_path = folder / "playbook.json"
        if not contract_path.is_file():
            continue
        try:
            data = json.loads(contract_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        contracts.append({
            "playbook_id": str(data.get("playbook_id", folder.name)),
            "match_rules": list(data.get("match_rules", [])),
            "allowed_indexes": list(data.get("allowed_indexes", [])),
            "allowed_lookups": list(data.get("allowed_lookups", [])),
            "max_auto_queries": int(data.get("max_auto_queries", 5)),
            "initial_query_count": len(data.get("initial_queries", [])),
            "path": str(contract_path),
            "folder": folder.name,
        })
    return contracts


def find_advisory_sop(search_name: str, max_chars: int = 6000) -> tuple[Path | None, str]:
    """Locate the closest matching SOP, rule summary, or <slug>.txt runbook for a correlation search."""
    normalized = re.sub(r"[^a-z0-9]+", " ", (search_name or "").lower()).strip()
    if not normalized:
        return None, ""
    tokens = [tok for tok in normalized.split() if len(tok) > 2 and tok not in {"rule", "the", "and", "for"}]
    if not tokens:
        return None, ""
    rule_slug = slugify_rule_title(search_name)
    preferred = (
        f"{rule_slug}.txt",
        f"{rule_slug}.md",
        "SOP_Investigation_Playbook.md",
        "SOP_Investigation_Workflow.md",
        "Rule_summary.md",
        "Optimization_and_Handling_Playbook.txt",
    )
    best_score = 0.0
    best_file: Path | None = None
    for root in _playbook_roots():
        for rank, ext in enumerate((".txt", ".md")):
            direct = root / f"{rule_slug}{ext}"
            if direct.is_file() and direct.stat().st_size > 0:
                score = 150.0 - rank * 0.5
                if score > best_score:
                    best_score = score
                    best_file = direct
    candidates = list(discover_playbooks())
    if HELPERS_DIR.is_dir():
        candidates.extend(path for path in HELPERS_DIR.iterdir() if path.is_dir() and path.name != "investigator")
    for folder in candidates:
        folder_norm = re.sub(r"[^a-z0-9]+", " ", folder.name.lower()).strip()
        if not folder_norm:
            continue
        hits = sum(1 for tok in tokens if tok in folder_norm)
        if hits == 0:
            continue
        ratio = hits / len(tokens)
        if ratio < 0.6:
            continue
        for rank, filename in enumerate(preferred):
            candidate = folder / filename
            if candidate.is_file() and candidate.stat().st_size > 0:
                score = ratio * 100.0 + hits - rank * 0.5
                if score > best_score:
                    best_score = score
                    best_file = candidate
                break
    if not best_file:
        return None, ""
    content = best_file.read_text(encoding="utf-8", errors="replace").strip()
    if len(content) > max_chars:
        content = content[:max_chars] + "\n... [truncated for prompt budget]"
    return best_file, content


def select_playbook(notable: dict[str, Any]) -> Path:
    """Suggest local playbooks based on notable rule/title and require confirmation."""
    reference = " ".join(first_value(notable, "search_name", "rule_name", "rule_title", "title").lower().split())
    candidates = []
    for path in discover_playbooks():
        name = " ".join(path.name.lower().split())
        score = sum(token in name for token in reference.split() if len(token) > 3)
        if score:
            candidates.append((score, path))
    candidates.sort(key=lambda item: (-item[0], str(item[1])))
    if candidates:
        suggested = candidates[0][1]
        answer = input(f"Suggested playbook: {suggested}. Use it? [Y/n]: ").strip().lower()
        if answer in ("", "y", "yes"):
            return suggested
    choices = candidates[:20] or [(0, path) for path in discover_playbooks()[:20]]
    print("\nAvailable local playbooks:")
    for position, (_, path) in enumerate(choices, start=1):
        print(f"  {position}. {path}")
    selected = input("Select playbook number: ").strip()
    if not selected.isdigit() or not 1 <= int(selected) <= len(choices):
        raise ValueError("Select one of the displayed playbook numbers.")
    return choices[int(selected) - 1][1]


def playbook_files(playbook: Path) -> list[str]:
    return [str(path) for path in sorted(playbook.rglob("*")) if path.is_file() and path.suffix.lower() in {".md", ".txt", ".spl"}]


GENERIC_AFFECTED_HOST_FIELDS = ("src_host", "orig_host", "dest_host", "dvc", "dest", "src", "host")

# Splunk Cloud ES deployments and correlation searches do not always use the same casing
# or entity aliases.  Preserve every original field and add only missing canonical
# names so the web and autonomous paths behave identically in both environments.
NOTABLE_FIELD_ALIASES: dict[str, tuple[str, ...]] = {
    "event_id": ("event_id", "eventid", "eventId", "eventID", "notable_id", "incident_id"),
    "search_name": ("search_name", "rule_name", "rule_title", "alert_name"),
    "rule_name": ("rule_name", "search_name", "rule_title", "alert_name"),
    "rule_title": ("rule_title", "title", "search_name", "rule_name", "alert_name"),
    "title": ("title", "rule_title", "search_name", "rule_name", "alert_name"),
    "description": ("description", "rule_description", "event_description", "message"),
    "src_host": ("src_host", "source_host", "orig_host"),
    "dest_host": ("dest_host", "destination_host"),
    # Splunk's reserved `source` metadata describes the event source (often the
    # correlation-search name), not a network/source entity. Never present it
    # as `src` when a notable's entity fields are unavailable.
    "src": ("src", "src_ip", "source_ip"),
    "dest": ("dest", "destination", "Destination", "dest_ip", "destination_ip", "DestinationIp"),
    "user": ("user", "User", "user_name", "username"),
    "status_label": ("status_label", "event_status", "status"),
}


def first_value(row: dict[str, Any], *fields: str) -> str:
    """Get the first populated field, treating Splunk field names case-insensitively."""
    casefolded = {str(key).casefold(): value for key, value in row.items()}
    for field in fields:
        value = str(row.get(field, casefolded.get(field.casefold(), ""))).strip()
        if value and value != "-":
            return value
    return ""


def normalize_notable_row(row: dict[str, Any]) -> dict[str, Any]:
    """Preserve a notable's fields while adding stable cross-environment aliases."""
    normalized = dict(row)
    for canonical, aliases in NOTABLE_FIELD_ALIASES.items():
        if not first_value(normalized, canonical):
            value = first_value(row, *aliases)
            if value:
                normalized[canonical] = value
    return normalized


def description_host(row: dict[str, Any]) -> str:
    """Infer one hostname for display only; never use this as search input automatically."""
    description = first_value(row, "description", "rule_description", "event_description", "message")
    match = re.search(r"\b(?:host|system|endpoint)\s+([A-Za-z0-9][A-Za-z0-9.-]+)", description, re.IGNORECASE)
    return match.group(1) if match else ""


def normalized_notable_entities(row: dict[str, Any], affected_host_fields: tuple[str, ...] = GENERIC_AFFECTED_HOST_FIELDS) -> dict[str, str]:
    """Return safe canonical entities and identify whether the host is structured or inferred."""
    row = normalize_notable_row(row)
    host = first_value(row, *affected_host_fields)
    if host:
        return {"affected_host": host, "affected_host_source": "structured"}
    inferred = description_host(row)
    return {"affected_host": inferred, "affected_host_source": "description" if inferred else "missing"}


def notable_host(row: dict[str, Any]) -> str:
    """Return the best structured affected endpoint, then a display-only inference."""
    return normalized_notable_entities(row)["affected_host"]


def notable_display_title(row: dict[str, Any]) -> str:
    """Render populated $field$ tokens from a live notable without discarding its raw fields."""
    row = normalize_notable_row(row)
    title = first_value(row, "title", "rule_title", "search_name") or "Untitled notable"

    def replace(match: re.Match[str]) -> str:
        field = match.group(1)
        value = first_value(row, field)
        return value or match.group(0)

    return re.sub(r"\$([A-Za-z_][A-Za-z0-9_]*)\$", replace, title)


def extract_ip(value: str) -> str:
    match = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", value)
    return match.group(0) if match else ""


def parse_timestamp(timestamp: str) -> datetime:
    """Parse common analyst-entered timestamps, Splunk output, or Unix epoch values."""
    value = str(timestamp).strip()
    # Splunk stats often returns first_seen/last_seen as epoch seconds. Accept
    # milliseconds too, while keeping the returned datetime timezone-naive for
    # compatibility with the existing analyst timestamp behavior.
    if re.fullmatch(r"\d{9, digit}", value):
        epoch = float(value)
        if epoch > 10_000_000_000:
            epoch /= 1000.0
        return datetime.fromtimestamp(epoch, tz=timezone.utc).replace(tzinfo=None)
    value = re.sub(r"\s+(EST|EDT)$", "", value, flags=re.IGNORECASE)
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        for timestamp_format in ("%m/%d/%Y %H:%M:%S", "%m/%d/%Y %H:%M", "%Y-%m-%d %H:%M:%S"):
            try:
                return datetime.strptime(value, timestamp_format)
            except ValueError:
                continue
    raise ValueError(
        "timestamp must be an ISO-8601 time or a common analyst format, "
        "for example 12/03/2026 15:08:54"
    )


def five_minute_window(timestamp: str) -> tuple[str, str]:
    """Return an ISO-8601 window around common analyst-entered timestamps."""
    event_time = parse_timestamp(timestamp)
    return (
        (event_time - timedelta(minutes=5)).isoformat(timespec="seconds"),
        (event_time + timedelta(minutes=5)).isoformat(timespec="seconds"),
    )


def is_lotl_outbound_playbook(playbook: Path) -> bool:
    return "suspicious lotl process outbound" in playbook.name.lower()


class LotlOutboundInvestigation:
    rule_name = "Endpoint - Suspicious LotL Process Outbound Connection - Rule"

    def __init__(self, client: SplunkClient | RdteSplunkClient, host: str, destination_ip: str, timestamp: str, user: str = "") -> None:
        self.client = client
        self.host = host
        self.destination_ip = destination_ip
        self.timestamp = timestamp
        self.user = user

    def run(self) -> list[SearchResult]:
        user_filter = f' OR User="*{self.user}*"' if self.user else ""
        earliest, latest = five_minute_window(self.timestamp)
        base = (
            'index=Windows sourcetype="XmlWinEventLog" '
            'source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" '
        )
        return [
            self.client.search(
                "rule-health",
                f'index=notable search_name="{self.rule_name}" | stats count earliest(_time) as first_seen latest(_time) as last_seen',
                "-30d",
                "now",
            ),
            self.client.search(
                "event-correlation",
                base
                + f'host="{self.host}*" EventCode IN (1,3,22) '
                + f'(DestinationIp="{self.destination_ip}"{user_filter}) '
                + '| table _time EventCode host User ProcessGuid ParentProcessGuid Image CommandLine ParentImage ParentCommandLine Initiated DestinationIp DestinationHostname DestinationPort QueryName QueryResults QueryStatus | sort 0 _time',
                earliest,
                latest,
            ),
            self.client.search(
                "destination-prevalence",
                base
                + f'EventCode=3 Initiated=true DestinationIp="{self.destination_ip}" '
                + '| stats count dc(host) as host_count values(host) as hosts values(User) as users values(Image) as images values(DestinationPort) as ports earliest(_time) as first_seen latest(_time) as last_seen',
                "-30d",
                "now",
            ),
            self.client.search(
                "dns-attribution",
                f'| inputlookup dns_resolution_map_v2.csv | search dest_ip="{self.destination_ip}" '
                '| table lc_host dest_ip remoteURL first_seen_epoch last_seen_epoch',
                "-30d",
                "now",
            ),
        ]


def write_playbook_context_report(arguments: argparse.Namespace, notable: dict[str, Any], playbook: Path, output: Path) -> Path:
    """Save a non-executing handoff when no workflow is registered yet."""
    report = {
        "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "workflow": "playbook-context-only",
        "input": vars(arguments),
        "selected_notable": notable,
        "selected_playbook": str(playbook),
        "playbook_files": playbook_files(playbook),
        "assessment": {
            "conclusion": "No executable query pack is registered for this selected playbook.",
            "recommended_disposition": "Undetermined",
        },
        "searches": [],
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return output


def write_report(results: list[SearchResult], arguments: argparse.Namespace, output: Path) -> Path:
    output.parent.mkdir(parents=True, exist_ok=True)
    evidence = {result.name: result.rows for result in results}
    primary = evidence.get("event-correlation", [])
    dns = evidence.get("dns-attribution", [])
    outbound = [row for row in primary if str(row.get("EventCode")) == "3" and row.get("DestinationIp") == arguments.destination_ip]
    process = next((row for row in primary if str(row.get("EventCode")) == "1"), {})
    dns_names = sorted({str(row.get("remoteURL", "")) for row in dns if row.get("remoteURL")})
    conclusion = "Pending analyst review"
    disposition = "Undetermined"
    if outbound and dns_names:
        conclusion = "Evidence supports a named DNS-attributed destination; review process purpose before closure."
        disposition = "Benign Positive - Suspicious But Expected (if authorized activity is confirmed)"
    report = {
        "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "workflow": "lotl-outbound",
        "input": vars(arguments),
        "assessment": {"conclusion": conclusion, "recommended_disposition": disposition},
        "key_evidence": {
            "process": process,
            "alerted_connections": outbound,
            "destination_dns_names": dns_names,
        },
        "searches": [asdict(result) for result in results],
    }
    output.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return output


def resolve_psql_binary() -> Path:
    env_psql = os.environ.get("SPLUNK_INVESTIGATOR_PSQL", "").strip()
    candidate = Path(env_psql) if env_psql else PSQL
    if candidate.is_file():
        return candidate
    on_path = shutil.which("psql")
    if on_path:
        return Path(on_path)
    raise RuntimeError(f"psql was not found at {candidate} or on PATH.")


def sqlite_db_path(environment: str | None = None) -> Path:
    override = os.environ.get("SPLUNK_INVESTIGATOR_SQLITE", "").strip()
    if override:
        return Path(override)
    db_name = active_database_name(environment)
    return HERE / f"{db_name}.sqlite3"


def _sqlite_connect(environment: str | None = None) -> sqlite3.Connection:
    db_path = sqlite_db_path(environment)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS investigations (
            id TEXT PRIMARY KEY,
            workflow TEXT NOT NULL,
            host TEXT NOT NULL,
            destination_ip TEXT,
            alert_timestamp TEXT NOT NULL,
            alert_user TEXT,
            created_at TEXT NOT NULL,
            report_path TEXT NOT NULL,
            assessment TEXT,
            gateway_assessment TEXT
        );
        CREATE TABLE IF NOT EXISTS investigation_searches (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            investigation_id TEXT NOT NULL,
            cycle_number INTEGER NOT NULL,
            search_name TEXT NOT NULL,
            spl TEXT NOT NULL,
            earliest TEXT NOT NULL,
            latest TEXT NOT NULL,
            row_count INTEGER NOT NULL,
            executed_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS investigation_search_results (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            search_id INTEGER NOT NULL,
            row_number INTEGER NOT NULL,
            result TEXT NOT NULL,
            UNIQUE (search_id, row_number)
        );
        CREATE TABLE IF NOT EXISTS investigation_turns (
            id TEXT PRIMARY KEY,
            investigation_id TEXT NOT NULL,
            turn_number INTEGER NOT NULL,
            state TEXT NOT NULL CHECK (state IN ('proposed', 'approved', 'rejected', 'executed', 'failed')),
            proposal TEXT NOT NULL,
            planner_model TEXT,
            created_at TEXT NOT NULL,
            decided_at TEXT,
            decided_by TEXT,
            execution_error TEXT,
            UNIQUE (investigation_id, turn_number)
        );
        CREATE TABLE IF NOT EXISTS investigation_turn_results (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            turn_id TEXT NOT NULL,
            row_number INTEGER NOT NULL,
            result TEXT NOT NULL,
            UNIQUE (turn_id, row_number)
        );
        """
    )
    return conn


def sqlite_execute(sql: str, variables: dict[str, str], environment: str | None = None) -> str:
    """Full-fidelity SQLite backend for every investigator/service query when PostgreSQL is absent."""
    compact = " ".join(sql.strip().split())
    upper = compact.upper()
    now_iso = datetime.now(timezone.utc).isoformat()
    conn = _sqlite_connect(environment)
    try:
        if upper.startswith("CREATE TABLE IF NOT EXISTS INVESTIGATION_TURNS"):
            conn.commit()
            return ""
        if upper.startswith("INSERT INTO INVESTIGATIONS "):
            conn.execute(
                "INSERT INTO investigations (id, workflow, host, destination_ip, alert_timestamp, alert_user, created_at, report_path, assessment, gateway_assessment) "
                "VALUES (?, ?, ?, NULLIF(?, ''), ?, NULLIF(?, ''), ?, ?, ?, ?)",
                (
                    variables["id"],
                    variables["workflow"],
                    variables["host"],
                    variables.get("destination_ip", ""),
                    variables["timestamp"],
                    variables.get("alert_user", ""),
                    now_iso,
                    variables["report_path"],
                    variables.get("assessment", "{}"),
                    variables.get("gateway", "null"),
                ),
            )
            conn.commit()
            return ""
        if upper.startswith("INSERT INTO INVESTIGATION_SEARCHES "):
            cur = conn.execute(
                "INSERT INTO investigation_searches (investigation_id, cycle_number, search_name, spl, earliest, latest, row_count, executed_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    variables["investigation_id"],
                    int(variables["cycle_number"]),
                    variables["search_name"],
                    variables["spl"],
                    variables["earliest"],
                    variables["latest"],
                    int(variables["row_count"]),
                    now_iso,
                ),
            )
            conn.commit()
            return str(cur.lastrowid)
        if upper.startswith("INSERT INTO INVESTIGATION_SEARCH_RESULTS "):
            rows = json.loads(variables["rows"]) if "rows" in variables else [json.loads(variables["result"])]
            start_num = 1 if "rows" in variables else int(variables["row_number"])
            for offset, row in enumerate(rows):
                conn.execute(
                    "INSERT INTO investigation_search_results (search_id, row_number, result) VALUES (?, ?, ?)",
                    (int(variables["search_id"]), start_num + offset, json.dumps(row)),
                )
            conn.commit()
            return ""
        if upper.startswith("SELECT REPORT_PATH FROM INVESTIGATIONS "):
            row = conn.execute("SELECT report_path FROM investigations WHERE id = ?", (variables["investigation_id"],)).fetchone()
            return str(row["report_path"]) if row else ""
        if upper.startswith("UPDATE INVESTIGATIONS SET ASSESSMENT"):
            conn.execute(
                "UPDATE investigations SET assessment = ?, gateway_assessment = ? WHERE id = ?",
                (variables["assessment"], variables["assessment"], variables["investigation_id"]),
            )
            conn.commit()
            return ""
        if "JSON_BUILD_OBJECT" in upper and "FROM INVESTIGATIONS" in upper:
            row = conn.execute(
                "SELECT id, workflow, host, destination_ip, alert_timestamp, alert_user, assessment FROM investigations WHERE id = ?",
                (variables["id"],),
            ).fetchone()
            if not row:
                return ""
            assessment = json.loads(row["assessment"]) if row["assessment"] else {}
            return json.dumps({
                "id": row["id"],
                "workflow": row["workflow"],
                "host": row["host"],
                "destination_ip": row["destination_ip"],
                "alert_timestamp": row["alert_timestamp"],
                "alert_user": row["alert_user"],
                "assessment": assessment,
            })
        if upper.startswith("SELECT COALESCE(MAX(TURN_NUMBER), 0) + 1 FROM INVESTIGATION_TURNS"):
            row = conn.execute(
                "SELECT COALESCE(MAX(turn_number), 0) + 1 AS next_turn FROM investigation_turns WHERE investigation_id = ?",
                (variables["investigation_id"],),
            ).fetchone()
            return str(row["next_turn"])
        if upper.startswith("INSERT INTO INVESTIGATION_TURNS "):
            conn.execute(
                "INSERT INTO investigation_turns (id, investigation_id, turn_number, state, proposal, planner_model, created_at) "
                "VALUES (?, ?, ?, 'proposed', ?, NULLIF(?, ''), ?)",
                (
                    variables["id"],
                    variables["investigation_id"],
                    int(variables["turn_number"]),
                    variables["proposal"],
                    variables.get("planner_model", ""),
                    now_iso,
                ),
            )
            conn.commit()
            return ""
        if upper.startswith("UPDATE INVESTIGATION_TURNS SET STATE = :'STATE'") or (
            upper.startswith("UPDATE INVESTIGATION_TURNS SET STATE") and "WHERE ID = :'ID'::UUID AND STATE = 'PROPOSED'" in upper
        ):
            cur = conn.execute(
                "UPDATE investigation_turns SET state = ?, decided_at = ?, decided_by = ? WHERE id = ? AND state = 'proposed'",
                (variables["state"], now_iso, variables["analyst"], variables["id"]),
            )
            conn.commit()
            return variables["id"] if cur.rowcount else ""
        if upper.startswith("SELECT PROPOSAL::TEXT FROM INVESTIGATION_TURNS "):
            row = conn.execute(
                "SELECT proposal FROM investigation_turns WHERE id = ? AND state = 'approved'",
                (variables["id"],),
            ).fetchone()
            return str(row["proposal"]) if row else ""
        if upper.startswith("INSERT INTO INVESTIGATION_TURN_RESULTS "):
            rows = json.loads(variables["rows"]) if "rows" in variables else [json.loads(variables["result"])]
            start_num = 1 if "rows" in variables else int(variables["row_number"])
            for offset, row in enumerate(rows):
                conn.execute(
                    "INSERT INTO investigation_turn_results (turn_id, row_number, result) VALUES (?, ?, ?)",
                    (variables["turn_id"], start_num + offset, json.dumps(row)),
                )
            conn.commit()
            return ""
        if upper.startswith("UPDATE INVESTIGATION_TURNS SET STATE = 'EXECUTED'"):
            conn.execute(
                "UPDATE investigation_turns SET state = 'executed', execution_error = NULL WHERE id = ?",
                (variables["id"],),
            )
            conn.commit()
            return ""
        if upper.startswith("UPDATE INVESTIGATION_TURNS SET STATE = 'FAILED'"):
            conn.execute(
                "UPDATE investigation_turns SET state = 'failed', execution_error = ? WHERE id = ?",
                (variables["error"], variables["id"]),
            )
            conn.commit()
            return ""
        if "FROM INVESTIGATION_TURNS T WHERE T.INVESTIGATION_ID" in upper:
            turns = conn.execute(
                "SELECT turn_number, id, state, proposal, planner_model, created_at, decided_at, decided_by, execution_error "
                "FROM investigation_turns WHERE investigation_id = ? ORDER BY turn_number",
                (variables["investigation_id"],),
            ).fetchall()
            if not turns:
                return ""
            timeline = []
            for turn in turns:
                res_rows = conn.execute(
                    "SELECT result FROM investigation_turn_results WHERE turn_id = ? ORDER BY row_number",
                    (turn["id"],),
                ).fetchall()
                timeline.append({
                    "turn_number": turn["turn_number"],
                    "id": turn["id"],
                    "state": turn["state"],
                    "proposal": json.loads(turn["proposal"]),
                    "planner_model": turn["planner_model"],
                    "created_at": turn["created_at"],
                    "decided_at": turn["decided_at"],
                    "decided_by": turn["decided_by"],
                    "execution_error": turn["execution_error"],
                    "results": [json.loads(item["result"]) for item in res_rows],
                })
            return json.dumps(timeline)
        raise RuntimeError(f"Unsupported SQLite fallback statement: {compact[:120]}")
    finally:
        conn.close()


def storage_backend_info(environment: str | None = None) -> dict[str, str]:
    """Return the selected local persistence backend.

    SQLite is the portable default for both Cloud ES/Cloud ES and Lab. PostgreSQL
    remains an opt-in integration for installations that explicitly set
    ``SPLUNK_INVESTIGATOR_STORAGE=postgresql``.
    """
    selected = os.environ.get("SPLUNK_INVESTIGATOR_STORAGE", "sqlite").strip().lower() or "sqlite"
    if selected != "postgresql":
        return {"backend": "sqlite", "target": str(sqlite_db_path(environment))}
    try:
        psql_bin = resolve_psql_binary()
        return {"backend": "postgresql", "target": f"{DATABASE_HOST}:{DATABASE_PORT}/{active_database_name(environment)}", "psql": str(psql_bin)}
    except RuntimeError:
        return {"backend": "sqlite", "target": str(sqlite_db_path(environment))}


def psql_execute(sql: str, variables: dict[str, str]) -> str:
    """Run persistence SQL against default SQLite or opted-in PostgreSQL."""
    if storage_backend_info()["backend"] == "sqlite":
        return sqlite_execute(sql, variables)
    psql_bin = resolve_psql_binary()
    db_name = active_database_name()
    db_host = os.environ.get("SPLUNK_INVESTIGATOR_PGHOST", DATABASE_HOST)
    db_port = os.environ.get("SPLUNK_INVESTIGATOR_PGPORT", DATABASE_PORT)
    db_user = os.environ.get("SPLUNK_INVESTIGATOR_PGUSER", DATABASE_USER)
    # PostgreSQL is an explicit opt-in. Do not wait for an interactive password
    # prompt or an indefinitely slow localhost connection during an investigation.
    connect_timeout = max(1, min(int(os.environ.get("SPLUNK_INVESTIGATOR_PGCONNECT_TIMEOUT", "10")), PSQL_TIMEOUT_SECONDS))
    command = [
        str(psql_bin), "-w", "-h", db_host, "-p", db_port, "-U", db_user,
        "-d", db_name, "-Atq", "-v", "ON_ERROR_STOP=1",
    ]
    for key, value in variables.items():
        command.extend(["-v", f"{key}={value}"])
    psql_environment = os.environ.copy()
    psql_environment["PGCONNECT_TIMEOUT"] = str(connect_timeout)
    try:
        completed = subprocess.run(
            command,
            input=sql,
            text=True,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=PSQL_TIMEOUT_SECONDS,
            check=False,
            env=psql_environment,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(
            f"PostgreSQL persistence timed out after {PSQL_TIMEOUT_SECONDS}s for {db_host}:{db_port}/{db_name}. "
            "Use the default SQLite backend, or verify the opted-in PostgreSQL connection."
        ) from exc
    if completed.returncode:
        raise RuntimeError(
            completed.stderr.strip()
            or f"PostgreSQL persistence failed for {db_host}:{db_port}/{db_name}; "
               "psql was instructed not to prompt for a password."
        )
    return completed.stdout.strip()


def persist_investigation(report: dict[str, Any], report_path: Path) -> str:
    """Persist report metadata, every search, and every raw result row locally."""
    investigation_id = str(uuid.uuid4())
    timestamp = five_minute_window(str(report["input"]["timestamp"]))[0]
    assessment = json.dumps(report.get("assessment", {}))
    gateway = json.dumps(report.get("gateway_draft_assessment")) if report.get("gateway_draft_assessment") else "null"
    psql_execute(
        "INSERT INTO investigations (id, workflow, host, destination_ip, alert_timestamp, alert_user, report_path, assessment, gateway_assessment) "
        "VALUES (:'id'::uuid, :'workflow', :'host', NULLIF(:'destination_ip', '')::inet, :'timestamp'::timestamptz, NULLIF(:'alert_user', ''), :'report_path', :'assessment'::jsonb, :'gateway'::jsonb);",
        {
            "id": investigation_id, "workflow": str(report["workflow"]), "host": str(report["input"]["host"]),
            "destination_ip": str(report["input"].get("destination_ip") or ""), "timestamp": timestamp,
            "alert_user": str(report["input"].get("user") or ""), "report_path": str(report_path),
            "assessment": assessment, "gateway": gateway,
        },
    )
    for cycle, search in enumerate(report.get("searches", []), start=1):
        rows = search.get("rows", [])
        search_id = psql_execute(
            "INSERT INTO investigation_searches (investigation_id, cycle_number, search_name, spl, earliest, latest, row_count) "
            "VALUES (:'investigation_id'::uuid, :cycle_number::integer, :'search_name', :'spl', :'earliest', :'latest', :row_count::integer) RETURNING id;",
            {
                "investigation_id": investigation_id, "cycle_number": str(cycle), "search_name": str(search["name"]),
                "spl": str(search["spl"]), "earliest": str(search["earliest"]), "latest": str(search["latest"]),
                "row_count": str(len(rows)),
            },
        )
        if rows:
            psql_execute(
                "INSERT INTO investigation_search_results (search_id, row_number, result) "
                "SELECT :search_id::bigint, elem.ord::integer, elem.val "
                "FROM jsonb_array_elements(:'rows'::jsonb) WITH ORDINALITY AS elem(val, ord);",
                {"search_id": search_id, "rows": json.dumps(rows)},
            )
    return investigation_id


def analyze_with_gateway(report: dict[str, Any], model: str) -> dict[str, Any]:
    """Request a draft assessment from an approved Gateway chat-completions model."""
    api_key = os.environ.get("LLM_TEST_API_KEY") or os.environ.get("LLM_TEST_API_KEY_USER")
    if not api_key and os.name == "nt":
        completed = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "[Environment]::GetEnvironmentVariable('LLM_TEST_API_KEY', 'User')"],
            text=True,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        api_key = completed.stdout.strip() if not completed.returncode else ""
    if not api_key:
        raise RuntimeError("LLM_TEST_API_KEY is not set for this process or the current Windows user.")
    if api_key.startswith("01000000d08c9ddf"):
        raise RuntimeError(
            "LLM_TEST_API_KEY contains a PowerShell ConvertFrom-SecureString blob, not the API key. "
            "Set the environment variable to the decrypted key before running this program."
        )
    prompt = (
        "You are a SOC analyst. Analyze this read-only Splunk evidence. Return JSON only with "
        "verdict, confidence, evidence_summary, evidence_gaps, recommended_status, "
        "recommended_disposition, closure_note_draft, and tuning_recommendation. Do not invent "
        "facts. Do not recommend any automatic containment or Splunk modification.\n\n"
        + json.dumps(report, ensure_ascii=False)
    )
    body = json.dumps({
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
        "temperature": 0.1,
    }).encode("utf-8")
    request = urllib.request.Request(
        GATEWAY_URL,
        data=body,
        headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=120) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"Gateway request failed with HTTP {exc.code}.") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Gateway request failed: {exc.reason}") from exc
    content = payload["choices"][0]["message"]["content"]
    try:
        return json.loads(content)
    except json.JSONDecodeError:
        return {"unstructured_draft": content}


def select_gateway_model(value: str) -> str:
    if value:
        if value not in (model[0] for model in GATEWAY_MODELS.values()):
            raise ValueError(f"Unsupported Gateway model: {value}")
        return value
    print("\nGateway model selector:")
    for option, (_, name) in GATEWAY_MODELS.items():
        print(f"  {option}. {name}")
    choice = input("Select model [1]: ").strip() or "1"
    if choice not in GATEWAY_MODELS:
        raise ValueError("Select one of the displayed model numbers.")
    return GATEWAY_MODELS[choice][0]


def prompt(value: str, label: str) -> str:
    return value or input(f"{label}: ").strip()


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run bounded, read-only Splunk investigation playbooks.")
    parser.add_argument("workflow", choices=["lotl-outbound"], nargs="?", default="lotl-outbound")
    parser.add_argument("--environment", choices=list(VALID_ENVIRONMENTS), default=active_environment())
    parser.add_argument("--host")
    parser.add_argument("--destination-ip")
    parser.add_argument("--timestamp", help="Splunk time expression or ISO timestamp, e.g. 2026-12-03T15:08:54")
    parser.add_argument("--user", default="")
    parser.add_argument("--max-rows", type=int, default=100)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--interactive", action="store_true", help="Prompt for missing investigation inputs.")
    parser.add_argument("--select-notable", action="store_true", help="List the analyst's open notables and select one from a numbered menu.")
    parser.add_argument("--gateway", action="store_true", help="Request a draft assessment from a selected Gateway model.")
    parser.add_argument("--gateway-model", choices=[model[0] for model in GATEWAY_MODELS.values()])
    parser.add_argument("--live", action="store_true", help="Print each initial playbook search and its first ten results as it executes.")
    parser.add_argument("--no-database", action="store_true", help="Do not persist the report, searches, and results to local PostgreSQL/SQLite.")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    profile = set_active_environment(args.environment)
    output_dir = active_output_dir(profile.environment_id)
    print(f"[runner] Active environment: {profile.display_name} ({profile.environment_id}) -> {profile.base_url}", flush=True)
    client = create_splunk_client(profile.environment_id, max_rows=args.max_rows, display_results=args.live)
    selected_notable = None
    selected_playbook = None
    if args.select_notable:
        selected_notable = resolve_raw_notable(client, notable_menu(client))
        selected_playbook = select_playbook(selected_notable)
        entity = normalized_notable_entities(selected_notable)
        if entity["affected_host_source"] == "description" and not args.host:
            raise ValueError("The notable has only a description-inferred host. Supply --host or choose a playbook with a structured entity mapping.")
        args.host = args.host or entity["affected_host"]
        args.destination_ip = args.destination_ip or extract_ip(first_value(selected_notable, "dest", "dest_ip", "destinationips", "alert_destination", "title"))
        args.timestamp = args.timestamp or first_value(selected_notable, "_time")
        args.user = args.user or first_value(selected_notable, "user")
        print(f"Selected playbook: {selected_playbook}", flush=True)
        print(f"Selected host: {args.host or '-'}", flush=True)
        print(f"Selected destination IP: {args.destination_ip or '-'}", flush=True)
        print(f"Selected timestamp: {args.timestamp or '-'}", flush=True)
        print(f"Selected user: {args.user or '-'}", flush=True)
        if not is_lotl_outbound_playbook(selected_playbook):
            output = args.output or output_dir / f"playbook-context-{datetime.now():%Y%m%d-%H%M%S}.json"
            report = write_playbook_context_report(args, selected_notable, selected_playbook, output)
            if not args.no_database:
                investigation_id = persist_investigation(json.loads(report.read_text(encoding="utf-8")), report)
                print(f"Investigation database ID: {investigation_id}", flush=True)
            print(f"Playbook context report written to: {report}", flush=True)
            print("No searches ran: register this playbook's query pack before investigation execution.", flush=True)
            return 0
    if args.interactive:
        args.host = prompt(args.host, "Host")
        args.destination_ip = prompt(args.destination_ip, "Destination IP")
        args.timestamp = prompt(args.timestamp, "Timestamp")
        args.user = prompt(args.user, "User (optional)")
    missing = [name for name in ("host", "destination_ip", "timestamp") if not getattr(args, name)]
    if missing:
        raise SystemExit("Missing required argument(s): " + ", ".join("--" + item.replace("_", "-") for item in missing))
    results = LotlOutboundInvestigation(client, args.host, args.destination_ip, args.timestamp, args.user).run()
    output = args.output or output_dir / f"lotl-outbound-{datetime.now():%Y%m%d-%H%M%S}.json"
    report = write_report(results, args, output)
    if args.gateway:
        report_data = json.loads(report.read_text(encoding="utf-8"))
        selected_model = select_gateway_model(args.gateway_model)
        report_data["gateway_draft_assessment"] = {
            "model": selected_model,
            "analysis": analyze_with_gateway(report_data, selected_model),
        }
        report.write_text(json.dumps(report_data, indent=2), encoding="utf-8")
    if not args.no_database:
        report_data = json.loads(report.read_text(encoding="utf-8"))
        investigation_id = persist_investigation(report_data, report)
        print(f"Investigation database ID: {investigation_id}", flush=True)
    print(f"Investigation report written to: {report}", flush=True)
    print("Review the report before applying any ES status, disposition, or correlation-search change.", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

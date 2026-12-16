"""Deterministic, policy-gated autonomous SPL planner.

The planner works on redacted investigation payloads (tokens such as
``[HOST_1]``) and produces bounded, read-only SPL suggestions. It is used by
the offline mock provider and by the SOC Platform bridge so an investigation
can keep moving without an LLM key while still respecting the same allowlists
and read-only policy gate as a live Gemini decision.
"""
from __future__ import annotations

import json
import re
from typing import Any, Iterable

from .query_policy import PolicyViolation, validate_spl

TOKEN_RE = re.compile(r"\[(USER|HOST|IP|EDIPI|EMAIL|SECRET|MAC|OTHER)_\d+\]")
DEFAULT_EARLIEST = "-24h"
DEFAULT_LATEST = "now"


def _tokens_by_kind(payload: Any) -> dict[str, list[str]]:
    """Return first-seen tokens grouped by kind from a redacted payload."""
    text = json.dumps(payload, default=str)
    grouped: dict[str, list[str]] = {}
    for match in TOKEN_RE.finditer(text):
        token, kind = match.group(0), match.group(1)
        bucket = grouped.setdefault(kind, [])
        if token not in bucket:
            bucket.append(token)
    return grouped


def _find_text(payload: Any, keys: Iterable[str]) -> str:
    """Find the first non-empty string value for any of ``keys``."""
    wanted = {key.lower() for key in keys}
    if isinstance(payload, dict):
        for key, value in payload.items():
            if str(key).lower() in wanted and isinstance(value, (str, int, float)):
                text = str(value).strip()
                if text:
                    return text
        for value in payload.values():
            found = _find_text(value, keys)
            if found:
                return found
    elif isinstance(payload, list):
        for item in payload:
            found = _find_text(item, keys)
            if found:
                return found
    return ""


def _time_bounds(investigation: Any) -> tuple[str, str]:
    """Use explicit investigation bounds when present, otherwise safe defaults."""
    earliest = _find_text(investigation, ("earliest", "earliest_time"))
    latest = _find_text(investigation, ("latest", "latest_time"))
    if earliest and latest:
        return earliest, latest
    window = investigation.get("time_window") if isinstance(investigation, dict) else None
    if isinstance(window, dict):
        earliest = str(window.get("earliest") or "").strip()
        latest = str(window.get("latest") or "").strip()
        if earliest and latest:
            return earliest, latest
    return DEFAULT_EARLIEST, DEFAULT_LATEST


def _escape(value: str) -> str:
    return str(value).replace("\\", "\\\\").replace('"', '\\"')


def _normalize_spl(spl: str) -> str:
    return re.sub(r"\s+", " ", (spl or "").strip().lower())


def _timeline_spls(timeline: list[dict[str, Any]] | None) -> set[str]:
    seen: set[str] = set()
    for turn in timeline or []:
        if not isinstance(turn, dict):
            continue
        proposal = turn.get("proposal") if isinstance(turn.get("proposal"), dict) else {}
        for candidate in (proposal.get("spl"), turn.get("spl")):
            if candidate:
                seen.add(_normalize_spl(str(candidate)))
    return seen


def _allowed(playbook: Any) -> tuple[list[str], list[str], int]:
    indexes = [str(item) for item in (getattr(playbook, "allowed_indexes", ()) or ())]
    lookups = [str(item) for item in (getattr(playbook, "allowed_lookups", ()) or ())]
    max_rows = int(getattr(playbook, "max_rows_per_query", 200) or 200)
    return indexes, lookups, max_rows


def _candidate_queries(
    investigation: dict[str, Any],
    playbook: Any,
) -> list[dict[str, Any]]:
    indexes, lookups, max_rows = _allowed(playbook)
    lowered_indexes = {item.lower() for item in indexes}
    lowered_lookups = {item.lower() for item in lookups}
    windows = "windows" in lowered_indexes
    notable = "notable" in lowered_indexes
    tokens = _tokens_by_kind(investigation)
    host = (tokens.get("HOST") or [""])[0]
    user = (tokens.get("USER") or [""])[0]
    ip = (tokens.get("IP") or [""])[0]
    search_name = _find_text(investigation, ("search_name", "rule_name", "rule_title", "correlation_search"))
    process_name = _find_text(investigation, ("process_name", "process", "image", "alert_process_name"))
    earliest, latest = _time_bounds(investigation)
    candidates: list[dict[str, Any]] = []

    def add(title: str, question: str, rationale: str, spl: str, *, earliest_value: str = earliest, latest_value: str = latest) -> None:
        candidates.append({
            "title": title,
            "question_answered": question,
            "rationale": rationale,
            "spl": spl.strip(),
            "earliest": earliest_value,
            "latest": latest_value,
            "max_rows": max_rows,
        })

    if windows and user:
        add(
            "Identity telemetry",
            "What raw events explain the alert for this identity?",
            "Collect bounded Windows telemetry for the redacted identity. Do not expand indexes.",
            f'index=Windows user="{_escape(user)}" | head {max_rows}',
        )
    elif windows and host:
        add(
            "Host telemetry",
            "What raw events explain the alert on this host?",
            "Collect bounded Windows telemetry for the redacted host. Do not expand indexes.",
            f'index=Windows host="{_escape(host)}" | head {max_rows}',
        )

    if windows and host:
        add(
            "Host and process telemetry",
            "What process and logon events occurred on the host?",
            "Collect bounded Windows process and logon telemetry for the redacted host.",
            f'index=Windows host="{_escape(host)}" | head {max_rows}',
        )

    if windows and (user or host):
        clauses = []
        if user:
            clauses.append(f'User="{_escape(user)}"')
            clauses.append(f'user="{_escape(user)}"')
        if host:
            clauses.append(f'host="{_escape(host)}"')
        scope = " OR ".join(clauses)
        add(
            "Triggering logon and process telemetry",
            "What raw logon, process, and network events explain the alert for this identity and host?",
            "Collect bounded Windows logon and process telemetry for the redacted identity and host. Do not expand indexes.",
            f"index=Windows ({scope}) EventCode IN (4624,4625,4688,1,3) "
            "| table _time host User user EventCode Image ParentImage CommandLine DestinationIp DestinationHostname "
            f"| sort 0 -_time | head {max_rows}",
        )

    if windows and (user or host):
        clauses = []
        if user:
            clauses.append(f'User="{_escape(user)}"')
            clauses.append(f'user="{_escape(user)}"')
        if host:
            clauses.append(f'host="{_escape(host)}"')
        scope = " OR ".join(clauses)
        add(
            "Actor and process lineage",
            "Which parent process, command line, and child process initiated the activity?",
            "Recover process creation lineage (EventCode 1/4688) for the redacted actor and host.",
            f"index=Windows ({scope}) EventCode IN (1,4688) "
            "| table _time host User Image ParentImage CommandLine ProcessGuid ParentProcessGuid "
            f"| sort 0 -_time | head {max_rows}",
        )

    process_lower = process_name.lower()
    if windows and (process_lower in {"powershell.exe", "pwsh.exe", "powershell", "pwsh"} or "powershell" in process_lower or "lotl" in search_name.lower()):
        add(
            "PowerShell script-block pivot",
            "What script block or command content ran in the shell session?",
            "Pivot from a bare shell launch to PowerShell Operational script-block logging (4103/4104).",
            'index=Windows source="XmlWinEventLog:Microsoft-Windows-PowerShell/Operational" EventCode IN (4103,4104) '
            f"| table _time host User ScriptBlockText | head {max_rows}",
        )

    if windows and ip:
        add(
            "Network activity to destination",
            "Which processes and hosts connected to the destination IP, and on which ports?",
            "Correlate network events (EventCode 3/22) with the redacted destination IP.",
            f'index=Windows (DestinationIp="{_escape(ip)}" OR dest="{_escape(ip)}" OR dest_ip="{_escape(ip)}") '
            "EventCode IN (3,22) | table _time host User Image DestinationIp DestinationPort QueryName QueryResults "
            f"| sort 0 -_time | head {max_rows}",
        )

    if windows and ip:
        add(
            "Destination prevalence",
            "How widely is the destination IP observed across hosts in the last 30 days?",
            "Measure 30-day enterprise prevalence for the redacted destination IP.",
            f'index=Windows (DestinationIp="{_escape(ip)}" OR dest="{_escape(ip)}") '
            f"| stats count by host | sort - count | head {max_rows}",
            earliest_value="-30d",
        )

    if notable and search_name:
        add(
            "Rule health and recent notables",
            "Is the correlation search firing repeatedly on benign workflows?",
            "Summarize recent notable volume and affected hosts for the same correlation search.",
            f'index=notable search_name="{_escape(search_name)}" '
            "| stats count dc(src_host) as host_count values(alert_destination) as dests values(process_name) as procs "
            "earliest(_time) as first_seen latest(_time) as last_seen",
            earliest_value="-30d",
        )

    if notable and search_name:
        add(
            "Notable context",
            "What fields and status does the originating notable carry?",
            "Read the bounded notable record for the same correlation search.",
            f'index=notable search_name="{_escape(search_name)}" '
            "| table _time event_id rule_name rule_title title search_name host src_host dest dest_host user status_label "
            f"| sort 0 -_time | head {max_rows}",
        )

    if windows and host:
        add(
            "Host sourcetype and event mix",
            "Which sourcetypes and event codes are present on the host around the alert?",
            "Summarize host telemetry coverage before narrowing to a single event source.",
            f'index=Windows host="{_escape(host)}" | stats count by sourcetype EventCode | sort - count | head {max_rows}',
        )

    if ip and "dns_resolution_map_v2.csv" in lowered_lookups:
        add(
            "DNS attribution lookup",
            "Does the approved DNS lookup attribute the destination IP to a known name or owner?",
            "Use the approved read-only DNS resolution lookup for the redacted destination IP.",
            f'| inputlookup dns_resolution_map_v2.csv | search dest="{_escape(ip)}" OR ip="{_escape(ip)}" | head {max_rows}',
        )

    return candidates


def suggest_queries(
    investigation: dict[str, Any],
    playbook: Any,
    timeline: list[dict[str, Any]] | None = None,
    *,
    limit: int = 5,
) -> list[dict[str, Any]]:
    """Return policy-validated SPL suggestions not already present in the timeline."""
    indexes, lookups, max_rows = _allowed(playbook)
    seen = _timeline_spls(timeline)
    suggestions: list[dict[str, Any]] = []
    for candidate in _candidate_queries(investigation, playbook):
        normalized = _normalize_spl(candidate["spl"])
        if normalized in seen:
            continue
        try:
            validate_spl(
                candidate["spl"],
                allowed_indexes=indexes,
                allowed_lookups=lookups,
                max_rows=candidate["max_rows"],
                playbook_max_rows=max_rows,
            )
        except PolicyViolation:
            continue
        seen.add(normalized)
        suggestions.append(candidate)
        if len(suggestions) >= max(1, int(limit)):
            break
    return suggestions


def _conclusion(
    investigation: dict[str, Any],
    timeline: list[dict[str, Any]] | None,
    playbook: Any,
    *,
    budget_exhausted: bool,
) -> dict[str, Any]:
    tokens = _tokens_by_kind(investigation)
    host = (tokens.get("HOST") or [""])[0]
    user = (tokens.get("USER") or [""])[0]
    search_name = _find_text(investigation, ("search_name", "rule_name", "rule_title", "correlation_search"))
    playbook_id = str(getattr(playbook, "playbook_id", "") or "investigation")
    executed = [turn for turn in (timeline or []) if isinstance(turn, dict) and turn.get("state") == "executed"]
    evidence_summary = []
    for turn in executed:
        proposal = turn.get("proposal") if isinstance(turn.get("proposal"), dict) else {}
        title = str(proposal.get("rationale") or proposal.get("title") or "bounded search")
        rows = turn.get("results") or []
        evidence_summary.append(f"Bounded search '{title[:120]}' returned {len(rows)} row(s).")
    if not evidence_summary:
        evidence_summary.append("No follow-up Splunk evidence was collected in this run.")
    gaps = [str(item) for item in (getattr(playbook, "required_questions", ()) or ())][:5]
    if budget_exhausted:
        gaps.append("Automatic query budget was exhausted before every question was answered.")
    subject = " ".join(part for part in (user, host) if part).strip() or "the submitted evidence"
    closure = (
        f"Investigated {search_name or playbook_id} for {subject}. "
        f"{len(executed)} bounded read-only search(es) executed. "
        "No Splunk notable status was changed."
    )
    return {
        "verdict": "Inconclusive",
        "verdict_summary": (
            f"Autonomous read-only investigation for {subject} collected bounded evidence; "
            "final disposition requires analyst review."
        ),
        "confidence": 0.62,
        "evidence_summary": evidence_summary,
        "evidence_gaps": gaps or ["Analyst review of the collected evidence is still required."],
        "recommended_status": "Pending",
        "recommended_disposition": "Undetermined",
        "closure_note": closure,
        "tuning_recommendation": "None required.",
    }


class DeterministicPlanner:
    """Offline planner that returns policy-validated query-or-conclude decisions."""

    name = "deterministic"

    def plan(
        self,
        investigation: dict[str, Any],
        timeline: list[dict[str, Any]],
        playbook: Any,
        budget_exhausted: bool = False,
    ) -> dict[str, Any]:
        if budget_exhausted:
            return {"action": "conclude", "conclusion": _conclusion(investigation, timeline, playbook, budget_exhausted=True)}
        suggestions = suggest_queries(investigation, playbook, timeline, limit=1)
        if not suggestions:
            return {"action": "conclude", "conclusion": _conclusion(investigation, timeline, playbook, budget_exhausted=False)}
        item = suggestions[0]
        return {
            "action": "query",
            "question_answered": item["question_answered"],
            "rationale": item["rationale"],
            "spl": item["spl"],
            "earliest": item["earliest"],
            "latest": item["latest"],
            "max_rows": item["max_rows"],
        }

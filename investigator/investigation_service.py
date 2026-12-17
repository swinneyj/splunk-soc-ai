"""UI-ready, approval-gated investigation service.

This module is intentionally separate from the current CLI. A future SOC Platform
route layer can call these methods without reimplementing planner, approval, or
read-only search controls.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import urllib.error
import urllib.request
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any

import investigator_helpers as helpers
import splunk_investigator as runner

FOUNDATION_DIR = os.path.dirname(__file__)
GLOBAL_POLICY_PATH = os.path.join(FOUNDATION_DIR, "policy.json")

MAX_ROWS = 1_000
DEFAULT_AUTO_ROWS = 200
VALID_STATES = {"proposed", "approved", "rejected", "executed", "failed"}
VALID_VERDICTS = {"True Positive", "Benign Positive", "False Positive", "Inconclusive"}
VALID_RECOMMENDED_STATUSES = {"Resolved", "In Progress", "Pending"}
VALID_RECOMMENDED_DISPOSITIONS = {
    "True Positive - Suspicious Activity",
    "Benign Positive - Suspicious But Expected",
    "False Positive - Incorrect Analytic Logic",
    "False Positive - Inaccurate Data",
    "Undetermined",
}
BLOCKED_SPL_COMMANDS = {"collect", "outputlookup", "outputcsv", "delete", "sendemail", "script", "run", "map"}


@dataclass(frozen=True)
class Playbook:
    playbook_id: str
    match_rules: tuple[str, ...]
    entity_mapping: dict[str, tuple[str, ...]]
    rule_schedule_context: str
    allowed_indexes: tuple[str, ...]
    allowed_lookups: tuple[str, ...]
    max_auto_queries: int
    max_rows_per_query: int
    initial_queries: tuple[dict[str, str], ...]
    required_questions: tuple[str, ...]
    conclusion_criteria: str


@dataclass(frozen=True)
class SearchProposal:
    rationale: str
    spl: str
    earliest: str
    latest: str
    max_rows: int = DEFAULT_AUTO_ROWS


@dataclass(frozen=True)
class AutonomousDecision:
    action: str
    question_answered: str = ""
    rationale: str = ""
    spl: str = ""
    earliest: str = ""
    latest: str = ""
    max_rows: int = DEFAULT_AUTO_ROWS
    conclusion: dict[str, Any] | None = None


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def load_playbook(path: str | os.PathLike[str]) -> Playbook:
    """Load the declarative per-playbook contract used by the autonomous engine."""
    source = os.fspath(path)
    with open(source, encoding="utf-8") as handle:
        data = json.load(handle)
    required = {
        "playbook_id", "match_rules", "entity_mapping", "rule_schedule_context", "allowed_indexes", "allowed_lookups", "max_auto_queries",
        "max_rows_per_query", "initial_queries", "required_questions", "conclusion_criteria",
    }
    missing = sorted(required - data.keys())
    if missing:
        raise ValueError("playbook.json is missing: " + ", ".join(missing))
    if not 1 <= int(data["max_auto_queries"]) <= 10:
        raise ValueError("max_auto_queries must be between 1 and 10.")
    if not 1 <= int(data["max_rows_per_query"]) <= MAX_ROWS:
        raise ValueError(f"max_rows_per_query must be between 1 and {MAX_ROWS}.")
    return Playbook(
        playbook_id=str(data["playbook_id"]),
        match_rules=tuple(map(str, data["match_rules"])),
        entity_mapping={key: tuple(map(str, value)) for key, value in data["entity_mapping"].items()},
        rule_schedule_context=str(data["rule_schedule_context"]),
        allowed_indexes=tuple(map(str, data["allowed_indexes"])),
        allowed_lookups=tuple(map(str, data["allowed_lookups"])),
        max_auto_queries=int(data["max_auto_queries"]),
        max_rows_per_query=int(data["max_rows_per_query"]),
        initial_queries=tuple(data["initial_queries"]),
        required_questions=tuple(map(str, data["required_questions"])),
        conclusion_criteria=str(data["conclusion_criteria"]),
    )


def validate_proposal(proposal: SearchProposal, playbook: Playbook | None = None) -> None:
    spl = proposal.spl.strip()
    if not spl:
        raise ValueError("A proposed search must include SPL.")
    normalized = spl.lower().replace(" ", "")
    if re.search(r"\bearliest\s*=|\blatest\s*=", spl, re.IGNORECASE):
        raise ValueError("SPL must not contain inline earliest/latest; use the proposal bounds passed to the REST API.")
    if "index=*" in normalized:
        raise ValueError("Unbounded index=* searches are prohibited.")
    for command in BLOCKED_SPL_COMMANDS:
        if re.search(rf"(?:^|\|)\s*{re.escape(command)}\b", spl, re.IGNORECASE):
            raise ValueError(f"Blocked SPL command: {command}.")
    named_indexes = re.findall(r"\bindex\s*=\s*([\w.-]+)", spl, re.IGNORECASE)
    lookups = re.findall(r"\binputlookup\s+([^\s|]+)", spl, re.IGNORECASE)
    if not named_indexes and not lookups and "`notable`" not in spl.lower():
        raise ValueError("A proposed search must name an approved index or inputlookup.")
    if playbook:
        is_generated = str(getattr(playbook, "playbook_id", "")).startswith("generated_")
        if playbook.allowed_indexes and not is_generated:
            disallowed_indexes = sorted({index for index in named_indexes if index.lower() not in {item.lower() for item in playbook.allowed_indexes}})
            if disallowed_indexes:
                raise ValueError("Disallowed index: " + ", ".join(disallowed_indexes))
        disallowed_lookups = sorted({lookup for lookup in lookups if lookup.lower() not in {item.lower() for item in playbook.allowed_lookups}})
        if disallowed_lookups:
            raise ValueError("Disallowed lookup: " + ", ".join(disallowed_lookups))
        if proposal.max_rows > playbook.max_rows_per_query:
            raise ValueError(f"max_rows exceeds this playbook cap of {playbook.max_rows_per_query}.")
    if not proposal.earliest or not proposal.latest:
        raise ValueError("A proposed search must include explicit earliest and latest bounds.")
    lookback = re.fullmatch(r"-([0-9]+)d", proposal.earliest.strip(), re.IGNORECASE)
    if lookback and int(lookback.group(1)) > 30:
        raise ValueError("Automatic search lookback cannot exceed 30 days.")
    if not 1 <= proposal.max_rows <= MAX_ROWS:
        raise ValueError(f"max_rows must be between 1 and {MAX_ROWS}.")


def ensure_schema() -> None:
    runner.psql_execute(
        """
        CREATE TABLE IF NOT EXISTS investigation_turns (
            id UUID PRIMARY KEY,
            investigation_id UUID NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
            turn_number INTEGER NOT NULL,
            state TEXT NOT NULL CHECK (state IN ('proposed', 'approved', 'rejected', 'executed', 'failed')),
            proposal JSONB NOT NULL,
            planner_model TEXT,
            created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            decided_at TIMESTAMPTZ,
            decided_by TEXT,
            execution_error TEXT,
            UNIQUE (investigation_id, turn_number)
        );
        CREATE TABLE IF NOT EXISTS investigation_turn_results (
            id BIGSERIAL PRIMARY KEY,
            turn_id UUID NOT NULL REFERENCES investigation_turns(id) ON DELETE CASCADE,
            row_number INTEGER NOT NULL,
            result JSONB NOT NULL,
            UNIQUE (turn_id, row_number)
        );
        CREATE INDEX IF NOT EXISTS idx_investigation_turns_case ON investigation_turns(investigation_id, turn_number);
        ALTER TABLE investigations ALTER COLUMN destination_ip DROP NOT NULL;
        """,
        {},
    )


def _next_turn_number(investigation_id: str) -> int:
    value = runner.psql_execute(
        "SELECT COALESCE(MAX(turn_number), 0) + 1 FROM investigation_turns WHERE investigation_id = :'investigation_id'::uuid;",
        {"investigation_id": investigation_id},
    )
    return int(value)


def propose_turn(investigation_id: str, proposal: SearchProposal, planner_model: str | None = None) -> str:
    """Store an AI or analyst proposed search; it remains non-executable until approved."""
    validate_proposal(proposal)
    turn_id = str(uuid.uuid4())
    runner.psql_execute(
        "INSERT INTO investigation_turns (id, investigation_id, turn_number, state, proposal, planner_model) "
        "VALUES (:'id'::uuid, :'investigation_id'::uuid, :turn_number::integer, 'proposed', :'proposal'::jsonb, NULLIF(:'planner_model', ''));",
        {
            "id": turn_id,
            "investigation_id": investigation_id,
            "turn_number": str(_next_turn_number(investigation_id)),
            "proposal": json.dumps(asdict(proposal)),
            "planner_model": planner_model or "",
        },
    )
    return turn_id


def decide_turn(turn_id: str, decision: str, analyst: str) -> None:
    if decision not in {"approved", "rejected"}:
        raise ValueError("decision must be approved or rejected")
    result = runner.psql_execute(
        "UPDATE investigation_turns SET state = :'state', decided_at = now(), decided_by = :'analyst' "
        "WHERE id = :'id'::uuid AND state = 'proposed' RETURNING id;",
        {"id": turn_id, "state": decision, "analyst": analyst},
    )
    if not result:
        raise ValueError("Only a proposed turn may be approved or rejected.")


def execute_approved_turn(
    turn_id: str,
    display_results: bool = False,
    environment: str | None = None,
    client: Any | None = None,
) -> dict[str, Any]:
    """Run exactly one analyst-approved bounded search and retain every result row."""
    raw = runner.psql_execute(
        "SELECT proposal::text FROM investigation_turns WHERE id = :'id'::uuid AND state = 'approved';",
        {"id": turn_id},
    )
    if not raw:
        raise ValueError("Turn is not approved or does not exist.")
    proposal = SearchProposal(**json.loads(raw))
    validate_proposal(proposal)
    try:
        active_client = client
        if active_client is None:
            active_client = runner.create_splunk_client(
                environment=environment,
                max_rows=proposal.max_rows,
                display_results=display_results,
            )
        else:
            active_client.max_rows = proposal.max_rows
            active_client.display_results = display_results
        result = active_client.search(
            f"turn-{turn_id}", proposal.spl, proposal.earliest, proposal.latest
        )
        if result.rows:
            runner.psql_execute(
                "INSERT INTO investigation_turn_results (turn_id, row_number, result) "
                "SELECT :'turn_id'::uuid, elem.ord::integer, elem.val "
                "FROM jsonb_array_elements(:'rows'::jsonb) WITH ORDINALITY AS elem(val, ord);",
                {"turn_id": turn_id, "rows": json.dumps(result.rows)},
            )
        runner.psql_execute(
            "UPDATE investigation_turns SET state = 'executed', execution_error = NULL WHERE id = :'id'::uuid;",
            {"id": turn_id},
        )
        return {"turn_id": turn_id, "state": "executed", "result_count": len(result.rows), "result": asdict(result)}
    except Exception as exc:
        runner.psql_execute(
            "UPDATE investigation_turns SET state = 'failed', execution_error = :'error' WHERE id = :'id'::uuid;",
            {"id": turn_id, "error": str(exc)},
        )
        raise


def investigation_timeline(investigation_id: str) -> list[dict[str, Any]]:
    """Return UI-ready turn history including proposals, approvals, and raw results."""
    raw = runner.psql_execute(
        "SELECT json_agg(data ORDER BY turn_number) FROM ("
        "SELECT t.turn_number, t.id, t.state, t.proposal, t.planner_model, t.created_at, t.decided_at, t.decided_by, t.execution_error, "
        "COALESCE((SELECT json_agg(r.result ORDER BY r.row_number) FROM investigation_turn_results r WHERE r.turn_id = t.id), '[]'::json) AS results "
        "FROM investigation_turns t WHERE t.investigation_id = :'investigation_id'::uuid) data;",
        {"investigation_id": investigation_id},
    )
    return json.loads(raw) if raw else []


def _gateway_json(model: str, prompt: str) -> dict[str, Any]:
    api_key = os.environ.get("LLM_TEST_API_KEY")
    if not api_key and os.name == "nt":
        key_lookup = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "[Environment]::GetEnvironmentVariable('LLM_TEST_API_KEY', 'User')"],
            text=True, capture_output=True, encoding="utf-8", errors="replace", check=False,
        )
        api_key = key_lookup.stdout.strip() if not key_lookup.returncode else ""
    if not api_key:
        raise RuntimeError("LLM_TEST_API_KEY is not configured.")
    payload = json.dumps({
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
        "temperature": 0,
        "response_format": {"type": "json_object"},
    }).encode("utf-8")
    request = urllib.request.Request(
        runner.GATEWAY_URL, data=payload,
        headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}, method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=120) as response:
            response_data = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"Gateway planning request failed with HTTP {exc.code}.") from exc
    content = response_data["choices"][0]["message"]["content"]
    return json.loads(content)


def request_gateway_proposal(investigation: dict[str, Any], timeline: list[dict[str, Any]], playbook_files: list[str], model: str) -> SearchProposal:
    """Ask Gateway for one proposal; retained for the manual compatibility CLI."""
    proposal = SearchProposal(**_gateway_json(model, build_planner_prompt(investigation, timeline, playbook_files)))
    validate_proposal(proposal)
    return proposal


def _decision_from_payload(payload: dict[str, Any], playbook: Playbook) -> AutonomousDecision:
    action = str(payload.get("action", "")).lower()
    if action not in {"query", "conclude"}:
        raise ValueError("Gateway response action must be query or conclude.")
    if action == "conclude":
        conclusion = payload.get("conclusion")
        if not isinstance(conclusion, dict):
            raise ValueError("A conclude response must contain a conclusion object.")
        required = {"verdict", "verdict_summary", "confidence", "evidence_summary", "evidence_gaps", "recommended_status", "recommended_disposition", "closure_note", "tuning_recommendation"}
        missing = sorted(required - conclusion.keys())
        if missing:
            raise ValueError("Final conclusion is missing: " + ", ".join(missing))
        if conclusion["verdict"] not in VALID_VERDICTS:
            raise ValueError("Conclusion verdict must be one of: " + ", ".join(sorted(VALID_VERDICTS)))
        if conclusion["recommended_status"] not in VALID_RECOMMENDED_STATUSES:
            raise ValueError("Conclusion recommended_status must be one of: " + ", ".join(sorted(VALID_RECOMMENDED_STATUSES)))
        if conclusion["recommended_disposition"] not in VALID_RECOMMENDED_DISPOSITIONS:
            raise ValueError("Conclusion recommended_disposition must be one of: " + ", ".join(sorted(VALID_RECOMMENDED_DISPOSITIONS)))
        if not str(conclusion["verdict_summary"]).strip():
            raise ValueError("Conclusion verdict_summary must not be empty.")
        confidence = float(conclusion["confidence"])
        if not 0 <= confidence <= 1:
            raise ValueError("Conclusion confidence must be between 0 and 1.")
        return AutonomousDecision(action="conclude", conclusion=conclusion)
    decision = AutonomousDecision(
        action="query",
        question_answered=str(payload.get("question_answered", "")),
        rationale=str(payload.get("rationale", "")),
        spl=str(payload.get("spl", "")),
        earliest=str(payload.get("earliest", "")),
        latest=str(payload.get("latest", "")),
        max_rows=int(payload.get("max_rows", playbook.max_rows_per_query)),
    )
    validate_proposal(SearchProposal(decision.rationale, decision.spl, decision.earliest, decision.latest, decision.max_rows), playbook)
    return decision


def request_autonomous_decision(investigation: dict[str, Any], timeline: list[dict[str, Any]], playbook: Playbook, model: str, budget_exhausted: bool = False, foundation_prompt: str = "") -> AutonomousDecision:
    """Ask the redacting Gemini gateway for one query-or-conclude decision.

    Raw investigation/timeline objects are redacted inside the session before
    any model call. Gateway is not used on this path.
    """
    from llm.gateway import InvestigationSession, attach_session, build_provider, current_session

    session = current_session()
    if session is None:
        provider_name = "mock" if str(model).lower() in {"mock", "offline"} else None
        session = attach_session(InvestigationSession(provider=build_provider(provider_name)))
        session.ingest("investigation", investigation)
        session.ingest("timeline", timeline)
    decision = session.request_decision(investigation, timeline, playbook, budget_exhausted, foundation_prompt)
    payload = {
        "action": decision.action,
        "question_answered": decision.question_answered,
        "rationale": decision.rationale,
        "spl": decision.spl,
        "earliest": decision.earliest,
        "latest": decision.latest,
        "max_rows": decision.max_rows,
        "conclusion": decision.conclusion,
    }
    return _decision_from_payload(payload, playbook)


def build_autonomous_prompt(investigation: dict[str, Any], timeline: list[dict[str, Any]], playbook: Playbook, budget_exhausted: bool, foundation_prompt: str = "") -> str:
    contract = {
        "playbook_id": playbook.playbook_id,
        "rule_schedule_context": playbook.rule_schedule_context,
        "allowed_indexes": playbook.allowed_indexes,
        "allowed_lookups": playbook.allowed_lookups,
        "max_auto_queries": playbook.max_auto_queries,
        "max_rows_per_query": playbook.max_rows_per_query,
        "required_questions": playbook.required_questions,
        "conclusion_criteria": playbook.conclusion_criteria,
    }
    schema_cheat_sheet = (
        "Splunk field schema: index=notable stores endpoint entities in src_host, orig_host, or dest; "
        "destination IP values may be in alert_destination or destinationips; do not use its host field as the endpoint. "
        "index=Windows Sysmon uses host, User, Image, CommandLine, ParentImage, ParentCommandLine, DestinationIp, "
        "DestinationPort, TargetFilename, and EventCode 1/3/11/22. PowerShell Operational telemetry uses source XmlWinEventLog:Microsoft-Windows-PowerShell/Operational, "
        "EventCode 4103/4104, UserID, and ScriptBlockText. dns_resolution_map_v2.csv uses lc_host, dest_ip, and remoteURL. "
    )
    temporal_guidance = (
        "When widening a time window, anchor index=Windows queries with selective base filters (host, source, EventCode, and Image, User, or ProcessGuid where known) before you sort newest-first with sort 0 -_time or sort 0 -last_seen; "
        "avoid unfiltered sort 0 -_time over large windows (prefer stats or head 200 for broad prevalence checks). "
        "If an earlier timeline turn failed or timed out, narrow the time window, add selective filters, or aggregate with stats instead of repeating the slow SPL. "
        "latest bounds are exclusive: pad an alert-time latest value by at least five minutes. "
        "If Sysmon EventCode 1 shows bare powershell.exe or pwsh.exe with no useful command line, pivot to bounded PowerShell Operational EventCode 4103/4104 telemetry using the recovered endpoint-activity time, not the correlation schedule timestamp. "
    )
    safety_rules = (
        "Do not put earliest= or latest= inside SPL; return time values only in the top-level earliest and latest JSON fields. "
        "If initial evidence already answers all required questions with ProcessGuid-linked EventCode 1/3/22 lineage, DNS attribution, and prevalence, return action=conclude on turn 1; do not run redundant verification searches. "
        "Conclude when the required evidence is answered, confidence is >= 0.80 with no high-impact gap, or budget_exhausted is true. "
        "If budget_exhausted is true, you must conclude and list evidence gaps. "
    )
    context = (
        f"Playbook contract: {json.dumps(contract)}\n"
        f"Budget exhausted: {json.dumps(budget_exhausted)}\n"
        f"Investigation: {json.dumps(investigation)}\n"
        f"Evidence timeline: {json.dumps(timeline)}"
    )
    if foundation_prompt:
        return f"{foundation_prompt}\n\nAdditional playbook guidance: {schema_cheat_sheet}{temporal_guidance}{safety_rules}\n\n{context}"
    return (
        "You are a SOC investigation agent operating read-only. Return JSON only. "
        "Return action=query with question_answered, rationale, spl, earliest, latest, max_rows; "
        "or action=conclude with conclusion containing verdict, verdict_summary, confidence, evidence_summary, evidence_gaps, "
        "recommended_status, recommended_disposition, closure_note, tuning_recommendation. verdict must be True Positive, Benign Positive, False Positive, or Inconclusive. "
        "Never propose a Splunk update, correlation-search change, or lookup write. "
        "Never recommend suppressing generic interactive shells or generic OS parents; only recommend narrowly scoped fixed-path exclusions after verified authorization. "
        + schema_cheat_sheet + temporal_guidance + safety_rules + "\n\n" + context
    )


def build_planner_prompt(investigation: dict[str, Any], timeline: list[dict[str, Any]], playbook_files: list[str]) -> str:
    """Return the constrained prompt a future Gateway route sends to the planner."""
    return (
        "You are a SOC investigation planner. Return JSON only with rationale, spl, earliest, latest, max_rows. "
        "Propose exactly one next read-only search. It must use a named index or an inputlookup, include explicit bounds, "
        "and never use index=*. Do not conclude or make Splunk modifications.\n\n"
        f"Investigation: {json.dumps(investigation)}\n"
        f"Executed/proposed turns: {json.dumps(timeline)}\n"
        f"Applicable local playbook files: {json.dumps(playbook_files)}"
    )

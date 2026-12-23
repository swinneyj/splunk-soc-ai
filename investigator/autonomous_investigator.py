#!/usr/bin/env python3
"""Autonomous, read-only investigation state machine."""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import time
import urllib.parse
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

AD_HOC_MAX_INPUT_BYTES = 1_000_000
AD_HOC_SECRET_PATTERN = re.compile(r"(?i)\b(password|passwd|token|api[_-]?key|authorization|cookie)\s*[:=]\s*[^\s,;]+")
AD_HOC_TIMESTAMP_PATTERN = re.compile(r"\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})\b")
AD_HOC_HOST_PATTERN = re.compile(r"(?i)\b(?:host|hostname|computer|src_host|dest_host)\s*[:=]\s*([A-Za-z0-9][A-Za-z0-9_.-]*)")

import investigation_service as service
import investigation_turn_cli as turn_cli
import investigator_helpers as helpers
import splunk_investigator as runner

FOUNDATION_DIR = Path(__file__).parent
GLOBAL_POLICY = helpers.load_policy(FOUNDATION_DIR / "policy.json")
DEFAULT_PLAYBOOK = runner.PLAYBOOKS / "Endpoint" / "Endpoint - Suspicious LoTL Process Outbound"


class RuleContractUnavailable(RuntimeError):
    """A selected notable has no verified executable contract in strict Cloud ES."""


def render_initial_queries(playbook: service.Playbook, values: dict[str, str]) -> list[service.SearchProposal]:
    queries = []
    for item in playbook.initial_queries:
        queries.append(service.SearchProposal(
            rationale=item["purpose"],
            spl=item["spl"].format(**values),
            earliest=item["earliest"].format(**values),
            latest=item["latest"].format(**values),
            max_rows=playbook.max_rows_per_query,
        ))
    return queries


def display_delta(question: str, result_count: int) -> None:
    print(f"Evidence delta: {question or 'Additional evidence collection'}", flush=True)
    print(f"Result count: {result_count}", flush=True)


def display_conclusion(conclusion: dict, report_path: Path, budget_exhausted: bool = False) -> None:
    heading = "AUTONOMOUS CONCLUSION: QUERY BUDGET EXHAUSTED" if budget_exhausted else "AUTONOMOUS CONCLUSION"
    print(f"\n=== {heading} ===", flush=True)
    print(f"Verdict: {conclusion.get('verdict', '-')}", flush=True)
    print(f"Confidence: {conclusion.get('confidence', '-')}", flush=True)
    print(f"Recommended ES action: {conclusion.get('recommended_status', '-')} / {conclusion.get('recommended_disposition', '-')}", flush=True)
    print(f"\nSummary:\n{conclusion.get('verdict_summary', '-')}", flush=True)
    evidence = conclusion.get("evidence_summary", [])
    if evidence:
        print("\nKey evidence:", flush=True)
        for item in evidence[:3]:
            print(f"- {item}", flush=True)
        if len(evidence) > 3:
            print(f"- {len(evidence) - 3} additional evidence item(s) are in the final report.", flush=True)
    gaps = conclusion.get("evidence_gaps", [])
    if gaps:
        print("\nEvidence gaps:", flush=True)
        for item in gaps:
            print(f"- {item}", flush=True)
    print(f"\nClosure note (copy/paste; not applied):\n{conclusion.get('closure_note', '-')}", flush=True)
    print(f"\nTuning recommendation (not applied):\n{conclusion.get('tuning_recommendation', '-')}", flush=True)
    print(f"\nFinal report: {report_path}", flush=True)


def initial_evidence_context(results: list[runner.SearchResult]) -> list[dict]:
    """Provide Gateway compact initial evidence and schemas without omitting initial searches."""
    context = []
    for result in results:
        fields = sorted({field for row in result.rows for field in row})
        context.append({
            "source": "initial_playbook_query",
            "name": result.name,
            "spl": result.spl,
            "earliest": result.earliest,
            "latest": result.latest,
            "result_count": len(result.rows),
            "fields": fields,
            "rows": result.rows[:50],
            "truncated_for_planner": len(result.rows) > 50,
        })
    return context


def compact_evidence(result: runner.SearchResult, source: str) -> dict:
    fields = sorted({field for row in result.rows for field in row})
    return {
        "source": source,
        "name": result.name,
        "spl": result.spl,
        "earliest": result.earliest,
        "latest": result.latest,
        "result_count": len(result.rows),
        "fields": fields,
        "rows": result.rows[:50],
        "truncated_for_planner": len(result.rows) > 50,
    }


def escape_spl_literal(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def _is_ipv4_literal(value: str) -> bool:
    parts = value.split(".")
    if len(parts) != 4:
        return False
    return all(part.isdigit() and 0 <= int(part) <= 255 for part in parts)


def build_cmdb_enrichment_spl(context: dict, initial_results: list[runner.SearchResult] | None = None) -> str | None:
    """Build a bounded AWS EC2 CMDB lookup SPL for candidate hosts/IPs in the investigation."""
    skip_values = {"", "unknown", "none", "null", "n/a", "-", "*", "localhost"}
    raw_candidates: list[str] = []
    for key in ("host", "destination_ip"):
        val = str(context.get(key) or "").strip()
        if val and val.lower() not in skip_values:
            raw_candidates.append(val)
    notable = context.get("notable")
    if isinstance(notable, dict):
        for key in ("host", "src_host", "dest_host", "orig_host", "dvc", "src", "dest", "src_ip", "dest_ip"):
            val = str(notable.get(key) or "").strip()
            if val and val.lower() not in skip_values:
                raw_candidates.append(val)
    for result in initial_results or ():
        for row in (result.rows or ())[:25]:
            if not isinstance(row, dict):
                continue
            for key in ("host", "src_host", "dest_host", "orig_host", "dvc", "src", "dest", "src_ip", "dest_ip"):
                val = str(row.get(key) or "").strip()
                if val and val.lower() not in skip_values:
                    raw_candidates.append(val)

    ips: list[str] = []
    hosts: list[str] = []
    for val in raw_candidates:
        if val.startswith("[") and val.endswith("]"):
            continue
        if _is_ipv4_literal(val):
            if val not in ips and len(ips) < 10:
                ips.append(val)
        else:
            if val not in hosts and len(hosts) < 10:
                hosts.append(val)
            if "." in val:
                short = val.split(".", 1)[0].strip()
                if short and short.lower() not in skip_values and short not in hosts and len(hosts) < 10:
                    hosts.append(short)

    clauses: list[str] = []
    if ips:
        clauses.append("PrivateIpAddress IN (" + ", ".join(f'"{escape_spl_literal(ip)}"' for ip in ips) + ")")
    if hosts:
        clauses.append("Hostname IN (" + ", ".join(f'"{escape_spl_literal(h)}"' for h in hosts) + ")")
    if not clauses:
        return None
    filter_expr = " OR ".join(clauses)
    return (
        'index="aws_description" sourcetype="aws:metadata" source="*:ec2_instances" '
        f"({filter_expr}) "
        "| dedup InstanceId "
        "| table OwnerId, Hostname, InstanceId, PlatformDetails, OSVersion, InstanceType, "
        "State.Name, PrivateIpAddress, Purpose, ServerFunction, Environment, PatchCycle, "
        "AppTier, Project, Customer, Managed, DomainName, ChangeRequest, NHDSM, BuildDate, "
        "FuncPOC, TechPOC, GovPOC "
        "| lookup AWSmos.csv MOnumber as OwnerId OUTPUT MOname as OwnerId"
    )


def collect_cmdb_enrichment(
    client: object,
    context: dict,
    initial_results: list[runner.SearchResult] | None = None,
) -> runner.SearchResult | None:
    """Query Splunk D AWS CMDB for host/IP owner, purpose, platform, and POC context."""
    spl = build_cmdb_enrichment_spl(context, initial_results)
    if not spl:
        return None
    print("[runner] Running Turn-0 CMDB enrichment (aws_description / ec2_instances)...", flush=True)
    try:
        return client.search("cmdb_ec2_enrichment", spl, "-24h@h", "now")
    except (runner.SearchError, ValueError) as exc:
        print(f"[runner] Turn-0 CMDB enrichment skipped/failed ({exc}); continuing.", flush=True)
        return None


def redact_ad_hoc_text(text: str) -> str:
    """Mask common secret assignments before local reporting or model planning."""
    return AD_HOC_SECRET_PATTERN.sub(lambda match: f"{match.group(1)}=<REDACTED>", text)


def load_ad_hoc_evidence(input_file: Path | None, pasted_text: str | None) -> tuple[str, str]:
    """Load bounded UTF-8 analyst evidence from exactly one file or pasted text."""
    if bool(input_file) == bool(pasted_text):
        raise ValueError("Provide exactly one of --input-file or --paste.")
    if input_file:
        if input_file.suffix.lower() not in {".json", ".jsonl", ".csv", ".txt", ".log"}:
            raise ValueError("--input-file supports only .json, .jsonl, .csv, .txt, or .log files.")
        raw = input_file.read_bytes()
        # Basename only. The web UI stages into %TEMP%\C:\Users\<ANALYST_USERNAME>\...,
        # and that profile name must never reach the model prompt.
        source = input_file.name
    else:
        raw = pasted_text.encode("utf-8")
        source = "pasted-text"
    if not raw:
        raise ValueError("Analyst-supplied evidence must not be empty.")
    if len(raw) > AD_HOC_MAX_INPUT_BYTES:
        raise ValueError(f"Analyst-supplied evidence exceeds the {AD_HOC_MAX_INPUT_BYTES:,}-byte limit.")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("Analyst-supplied evidence must be UTF-8 text.") from exc
    return redact_ad_hoc_text(text), source


def parse_ad_hoc_records(text: str, source: str) -> list[dict[str, Any]]:
    """Parse structured input where possible; otherwise retain redacted text verbatim."""
    suffix = Path(source).suffix.lower()
    try:
        if suffix == ".json":
            parsed = json.loads(text)
            return parsed if isinstance(parsed, list) else [parsed]
        if suffix == ".jsonl":
            return [json.loads(line) for line in text.splitlines() if line.strip()]
        if suffix == ".csv":
            return list(csv.DictReader(text.splitlines()))
    except (csv.Error, json.JSONDecodeError) as exc:
        raise ValueError(f"Unable to parse analyst-supplied {suffix} evidence: {exc}") from exc
    return [{"raw_text": text}]


def normalize_ad_hoc_bound(value: str) -> str:
    """Resolve bounded Splunk-style relative times for local timestamp persistence."""
    if value == "now":
        return datetime.now().astimezone().isoformat(timespec="seconds")
    match = re.fullmatch(r"-(\d+)([smhd])", value, re.IGNORECASE)
    if match:
        amount, unit = match.groups()
        keyword = {"s": "seconds", "m": "minutes", "h": "hours", "d": "days"}[unit.lower()]
        delta = timedelta(**{keyword: int(amount)})
        return (datetime.now().astimezone() - delta).isoformat(timespec="seconds")
    runner.parse_timestamp(value)
    return value


def ad_hoc_context(records: list[dict[str, Any]], text: str, source: str, earliest: str | None, latest: str | None) -> tuple[dict, str, str]:
    """Derive bounded generic investigation context without asserting submitted values are verified."""
    serialized = json.dumps(records, default=str)
    timestamps = AD_HOC_TIMESTAMP_PATTERN.findall(serialized)
    if not (earliest and latest):
        if not timestamps:
            raise ValueError("Ad hoc evidence has no ISO-8601 timestamps; provide both --earliest and --latest.")
        earliest, latest = min(timestamps), max(timestamps)
    if not earliest or not latest:
        raise ValueError("Both --earliest and --latest are required when timestamps are absent.")
    earliest, latest = normalize_ad_hoc_bound(earliest), normalize_ad_hoc_bound(latest)
    entities = helpers.normalize_entities(next((row for row in records if isinstance(row, dict)), {}))
    if not entities["host_short"]:
        host_match = AD_HOC_HOST_PATTERN.search(text)
        entities["host_short"] = host_match.group(1).split(".")[0] if host_match else "analyst-submitted"
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    return {
        "id": None,
        "workflow": "ad_hoc_log_submission",
        "host": entities["host_short"],
        "destination_ip": None,
        "alert_timestamp": latest,
        "alert_user": entities["user_short"],
        "assessment": {"alert_process_name": "", "alert_destination": ""},
        "ad_hoc_submission": {
            "source": source,
            "record_count": len(records),
            "sha256": digest,
            "provenance": "analyst-submitted-unverified",
        },
    }, earliest, latest


def generic_ad_hoc_playbook() -> service.Playbook:
    """Use policy allowlists with no rule-specific initial SPL or assumed field semantics."""
    return service.Playbook(
        "ad_hoc_log_submission", (), {}, "No correlation rule is associated with this analyst-supplied evidence.",
        tuple(GLOBAL_POLICY["allowed_indexes"]), tuple(GLOBAL_POLICY["allowed_lookups"]),
        GLOBAL_POLICY["execution_limits"]["max_auto_queries"], GLOBAL_POLICY["execution_limits"]["max_rows_per_query"], (),
        ("What does the submitted evidence establish?", "What approved Splunk evidence corroborates or contradicts it?"),
        "Conclude only with provenance-aware findings; submitted evidence is not independently verified until corroborated.",
    )


def _extract_drilldown_search(definition: dict, notable: dict) -> str:
    """Extract drilldown SPL from singular or plural (JSON array) ES saved-search fields."""
    direct = runner.first_value(
        definition,
        "drilldown_search",
        "action.notable.param.drilldown_search",
    ) or runner.first_value(notable, "drilldown_search")
    if direct:
        return direct
    raw_plural = (definition or {}).get("action.notable.param.drilldown_searches") or (notable or {}).get("drilldown_searches")
    if not raw_plural:
        return ""
    parsed = raw_plural
    if isinstance(raw_plural, str):
        try:
            parsed = json.loads(raw_plural)
        except json.JSONDecodeError:
            return raw_plural.strip()
    if isinstance(parsed, list):
        searches = [str(item.get("search") or "").strip() for item in parsed if isinstance(item, dict) and item.get("search")]
        return searches[0] if len(searches) == 1 else "\n\n".join(searches)
    if isinstance(parsed, dict) and parsed.get("search"):
        return str(parsed["search"]).strip()
    return ""


def adaptive_response_drilldown_spl(notable: dict) -> str:
    """Build a finding-specific, read-only Cloud ES adaptive-response query.

    Incident Review adaptive-response links correlate modaction records by either
    sid/rid or orig_sid/orig_rid. Return no query unless a complete pair exists;
    this deliberately avoids broad adaptive-response discovery.
    """
    clauses: list[str] = []
    for sid_field, rid_field in (("sid", "rid"), ("orig_sid", "orig_rid")):
        sid = runner.first_value(notable, sid_field)
        rid = runner.first_value(notable, rid_field)
        if sid and rid:
            clauses.append(
                f'({sid_field}="{escape_spl_literal(sid)}" {rid_field}="{escape_spl_literal(rid)}")'
            )
    if not clauses:
        return ""
    return "tag=modaction (" + " OR ".join(clauses) + ") | head 200"


def drilldown_time_bounds(url: str) -> tuple[str, str]:
    """Extract bounded Incident Review drilldown times, retaining safe defaults."""
    if not url:
        return "-30d", "now"
    try:
        values = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
    except ValueError:
        return "-30d", "now"
    return (values.get("earliest") or ["-30d"])[0], (values.get("latest") or ["now"])[0]


def _run_bootstrap_search(
    client: runner.SplunkClient,
    name: str,
    spl: str,
    earliest: str,
    latest: str,
    errors: dict[str, str],
) -> tuple[runner.SearchResult, str]:
    """Run a Turn-0 bootstrap search without letting a timeout or error abort the investigation."""
    try:
        return client.search(name, spl, earliest, latest), ""
    except (runner.SearchError, ValueError) as exc:
        message = str(exc)
        errors[name] = message
        print(f"[runner] Turn-0 search '{name}' skipped/failed ({message}); continuing.", flush=True)
        return runner.SearchResult(name, spl, earliest, latest, []), message


def turn_zero_bootstrap(client: runner.SplunkClient, notable: dict, policy: dict) -> tuple[dict, list[runner.SearchResult]]:
    """Collect generic, read-only rule context before model planning."""
    evidence: list[runner.SearchResult] = []
    bootstrap_errors: dict[str, str] = {}
    raw_event_id = runner.first_value(notable, "event_id")
    if raw_event_id:
        result, _ = _run_bootstrap_search(
            client,
            "turn-zero-full-notable",
            f'index=notable event_id="{escape_spl_literal(raw_event_id)}"',
            "-30d",
            "now",
            bootstrap_errors,
        )
        evidence.append(result)
        if result.rows:
            notable = {**notable, **result.rows[0]}

    # Collect ES adaptive-response/action outcomes before any model planning.
    # These are finding-specific evidence and must be visible alongside the
    # saved-search drilldown, not inferred from the final conclusion.
    adaptive_actions_error = ""
    if raw_event_id:
        adaptive_actions, adaptive_actions_error = _run_bootstrap_search(
            client,
            "turn-zero-adaptive-actions",
            f'index=notable event_id="{escape_spl_literal(raw_event_id)}" '
            "| table _time event_id action action_name action_type action_id action_status "
            "adaptive_response adaptive_response_name adaptive_response_status response_action "
            "response_status action_result action_message action_time owner status status_label",
            "-30d",
            "now",
            bootstrap_errors,
        )
    else:
        adaptive_actions = runner.SearchResult(
            "turn-zero-adaptive-actions",
            "index=notable",
            "-30d",
            "now",
            [],
        )
    evidence.append(adaptive_actions)

    # ES Incident Review uses a SID/RID-paired tag=modaction drilldown for the
    # finding. Run only that exact pair (never a broad adaptive-response search)
    # when both values are present on the selected/full notable.
    modaction_spl = adaptive_response_drilldown_spl(notable)
    modaction_error = ""
    if modaction_spl:
        drilldown_url = runner.first_value(notable, "drilldown_url")
        modaction_earliest, modaction_latest = drilldown_time_bounds(drilldown_url)
        modaction_result, modaction_error = _run_bootstrap_search(
            client,
            "turn-zero-adaptive-response-drilldown",
            modaction_spl,
            modaction_earliest,
            modaction_latest,
            bootstrap_errors,
        )
        evidence.append(modaction_result)

    normalized = helpers.normalize_entities(notable)
    search_name = runner.first_value(notable, "search_name", "rule_name")
    metadata: dict = {
        "search_name": search_name,
        "entity_normalization": normalized,
        "adaptive_actions_collected": not bool(adaptive_actions_error),
        "adaptive_actions_result_count": len(adaptive_actions.rows),
        "adaptive_response_drilldown_executed": bool(modaction_spl) and not bool(modaction_error),
    }
    if search_name:
        introspection, _ = _run_bootstrap_search(
            client,
            "turn-zero-rule-definition",
            "| rest /servicesNS/-/-/saved/searches splunk_server=local "
            f'| search title="{escape_spl_literal(search_name)}" '
            "| table title search cron_schedule dispatch.earliest_time dispatch.latest_time description "
            "action.notable.param.drilldown_search action.notable.param.drilldown_searches "
            "action.notable.param.drilldown_earliest_offset "
            "action.notable.param.drilldown_latest_offset drilldown_search drilldown_earliest drilldown_latest "
            "drilldown_url",
            "-24h",
            "now",
            bootstrap_errors,
        )
        evidence.append(introspection)
        definition = introspection.rows[0] if introspection.rows else {}
        if definition:
            metadata["rule_definition"] = definition

        # Some Lab/ES REST responses omit the notable's finding-specific
        # drilldown fields even though Incident Review exposes the drilldown.
        # For the inactive-account analytic, the documented finding drilldown
        # is deterministic and read-only: access_tracker keyed by the alert
        # user. Execute it before rule-health or Gateway planning so lastTime,
        # identity, and destination fields can drive the investigation.
        drilldown = _extract_drilldown_search(definition, notable)
        drilldown_url = runner.first_value(definition, "drilldown_url")
        if not drilldown and drilldown_url:
            try:
                query_values = urllib.parse.parse_qs(urllib.parse.urlparse(drilldown_url).query)
                drilldown = (query_values.get("q") or [""])[0]
            except ValueError:
                drilldown = ""
        user = runner.first_value(notable, "user", "User", "user_name")
        if not drilldown and search_name.lower() == "access - inactive account usage - rule" and user:
            drilldown = (
                f'| `access_tracker` | search user="{escape_spl_literal(user)}" '
                "| `uitime(firstTime)` | `uitime(second2lastTime)` | `uitime(lastTime)`"
            )
            metadata["drilldown_source"] = "deterministic-inactive-account-fallback"
        safe_drilldown, errors = helpers.render_safe_drilldown(drilldown, notable, policy)
        # The access_tracker macro is an approved ES read-only drilldown but
        # has no literal index= clause; execute this known-safe bootstrap query
        # directly after token validation rather than discarding it.
        if drilldown and "`access_tracker`" in drilldown and not safe_drilldown and not errors:
            safe_drilldown = drilldown
        metadata["drilldown_hint"] = drilldown
        metadata["drilldown_url"] = drilldown_url
        if safe_drilldown:
            earliest = runner.first_value(
                definition,
                "drilldown_earliest",
                "action.notable.param.drilldown_earliest_offset",
            ) or "-30d"
            latest = runner.first_value(
                definition,
                "drilldown_latest",
                "action.notable.param.drilldown_latest_offset",
            ) or "now"
            drilldown_result, drilldown_error = _run_bootstrap_search(
                client, "turn-zero-drilldown", safe_drilldown, earliest, latest, bootstrap_errors
            )
            evidence.append(drilldown_result)
            metadata["drilldown_executed"] = not bool(drilldown_error)
            metadata["drilldown_bounds"] = {"earliest": earliest, "latest": latest}
            if drilldown_error:
                metadata["drilldown_error"] = drilldown_error
        elif errors:
            metadata["drilldown_not_executed"] = errors

        rule_health, _ = _run_bootstrap_search(
            client,
            "turn-zero-rule-health",
            f'index=notable search_name="{escape_spl_literal(search_name)}" '
            "| stats count dc(src_host) as host_count values(alert_destination) as dests values(process_name) as procs "
            "earliest(_time) as first_seen latest(_time) as last_seen",
            "-30d",
            "now",
            bootstrap_errors,
        )
        evidence.append(rule_health)
    if bootstrap_errors:
        metadata["bootstrap_errors"] = bootstrap_errors
    return {"notable": notable, "rule_metadata": metadata}, evidence


def persist_initial_results(investigation_id: str, results: list[runner.SearchResult]) -> None:
    for number, result in enumerate(results, start=1):
        search_id = runner.psql_execute(
            "INSERT INTO investigation_searches (investigation_id, cycle_number, search_name, spl, earliest, latest, row_count) "
            "VALUES (:'investigation_id'::uuid, :cycle_number::integer, :'search_name', :'spl', :'earliest', :'latest', :row_count::integer) RETURNING id;",
            {
                "investigation_id": investigation_id, "cycle_number": str(number), "search_name": result.name,
                "spl": result.spl, "earliest": result.earliest, "latest": result.latest, "row_count": str(len(result.rows)),
            },
        )
        if result.rows:
            runner.psql_execute(
                "INSERT INTO investigation_search_results (search_id, row_number, result) "
                "SELECT :search_id::bigint, elem.ord::integer, elem.val "
                "FROM jsonb_array_elements(:'rows'::jsonb) WITH ORDINALITY AS elem(val, ord);",
                {"search_id": search_id, "rows": json.dumps(result.rows)},
            )


def _report_searches(initial_results: list[runner.SearchResult], timeline: list[dict]) -> list[dict]:
    searches = [
        {
            "name": result.name,
            "spl": result.spl,
            "earliest": result.earliest,
            "latest": result.latest,
            "rows": result.rows,
        }
        for result in initial_results
    ]
    for turn in timeline:
        if turn["state"] != "executed":
            continue
        proposal = turn["proposal"]
        searches.append({
            "name": f"automated-turn-{turn['turn_number']}",
            "spl": proposal["spl"],
            "earliest": proposal["earliest"],
            "latest": proposal["latest"],
            "rows": turn["results"],
            "rationale": proposal["rationale"],
        })
    return searches


def persist_final_conclusion(
    investigation_id: str,
    initial_results: list[runner.SearchResult],
    conclusion: dict,
    model: str,
    reason: str,
) -> Path:
    """Persist the authoritative final report and assessment without changing Splunk."""
    report_path_raw = runner.psql_execute(
        "SELECT report_path FROM investigations WHERE id = :'investigation_id'::uuid;",
        {"investigation_id": investigation_id},
    )
    if not report_path_raw:
        raise RuntimeError("Investigation report path was not found.")
    report_path = Path(report_path_raw)
    report = json.loads(report_path.read_text(encoding="utf-8"))
    timeline = service.investigation_timeline(investigation_id)
    report["assessment"] = {
        **conclusion,
        "completion_reason": reason,
        "model": model,
        "completed_at": datetime.now().astimezone().isoformat(timespec="seconds"),
    }
    report["searches"] = _report_searches(initial_results, timeline)
    from llm.gateway import current_session

    session = current_session()
    if session is not None:
        audit_payload = session.wire_audit()
        audit_payload["model"] = model
        audit_path = report_path.with_name(report_path.stem + ".gemini_redacted_audit.json")
        audit_path.write_text(json.dumps(audit_payload, indent=2), encoding="utf-8")
        report["redacted_audit_path"] = str(audit_path)
        print(f"[runner] Redacted Gemini wire audit saved: {audit_path}", flush=True)
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    assessment = json.dumps(report["assessment"])
    runner.psql_execute(
        "UPDATE investigations SET assessment = :'assessment'::jsonb, gateway_assessment = :'assessment'::jsonb WHERE id = :'investigation_id'::uuid;",
        {"investigation_id": investigation_id, "assessment": assessment},
    )
    return report_path


def resolve_playbook_contract(
    notable: dict,
    requested_playbook: Path | None = None,
    *,
    saved_search: str = "",
    schedule_context: str = "",
    drilldown_search: str = "",
) -> Path:
    """Route to a matching contract or create a local conservative contract for a new rule."""
    search_name = runner.first_value(notable, "search_name", "rule_name")
    contracts = [
        candidate / "playbook.json"
        for candidate in runner.discover_playbooks()
        if (candidate / "playbook.json").is_file()
    ]
    matches = [
        contract for contract in contracts
        if search_name and any(rule.lower() in search_name.lower() for rule in service.load_playbook(contract).match_rules)
    ]
    if requested_playbook:
        contract = requested_playbook / "playbook.json"
        if not contract.is_file():
            raise RuntimeError(f"Requested playbook has no executable contract: {requested_playbook}")
        if contract not in matches:
            raise RuntimeError("Requested playbook is not registered for the selected correlation search.")
        return contract
    if len(matches) == 1:
        return matches[0]
    if not matches:
        kwargs = {"drilldown_search": drilldown_search} if drilldown_search else {}
        generated = runner.ensure_generated_playbook(
            search_name, saved_search, schedule_context, **kwargs
        )
        print(f"[runner] Generated local playbook contract: {generated.parent}", flush=True)
        return generated
    raise RuntimeError(f"Multiple executable playbooks match '{search_name}'; refine their match_rules.")


def select_and_persist_investigation(
    client: runner.SplunkClient | runner.RdteSplunkClient,
    policy: dict,
    requested_playbook: Path | None = None,
    notable: dict | None = None,
) -> tuple[str, dict, service.Playbook, dict, list[runner.SearchResult]]:
    profile = runner.load_environment_profile()
    print(f"[runner] Resolving raw notable record from {profile.display_name}", flush=True)
    notable = runner.resolve_raw_notable(client, notable or runner.notable_menu(client))
    # Turn-0 retrieves saved-search metadata used to make a safe local contract
    # when this is the first occurrence of a correlation-search rule.
    print("[runner] Running Turn-0 correlation search bootstrap", flush=True)
    bootstrap_context, bootstrap_results = turn_zero_bootstrap(client, notable, policy)
    notable = bootstrap_context["notable"]
    definition = bootstrap_context.get("rule_metadata", {}).get("rule_definition", {})
    selected_contract = resolve_playbook_contract(
        notable,
        requested_playbook,
        saved_search=runner.first_value(definition, "search"),
        schedule_context=(
            "Generated locally from Turn-0 saved-search metadata. "
            f"Schedule: {runner.first_value(definition, 'cron_schedule') or 'not reported'}; "
            f"dispatch earliest: {runner.first_value(definition, 'dispatch.earliest_time') or 'not reported'}; "
            f"dispatch latest: {runner.first_value(definition, 'dispatch.latest_time') or 'not reported'}."
        ),
        drilldown_search=str(
            bootstrap_context.get("rule_metadata", {}).get("drilldown_hint")
            or _extract_drilldown_search(definition, notable)
        ),
    )
    playbook = service.load_playbook(selected_contract)
    print(f"Using executable contract: {selected_contract.parent}", flush=True)
    entity_fields = tuple(playbook.entity_mapping.get("affected_host_fields", runner.GENERIC_AFFECTED_HOST_FIELDS))
    entity = runner.normalized_notable_entities(notable, entity_fields)
    if entity["affected_host_source"] != "structured":
        raise RuntimeError("Selected notable has no structured affected-host field for this playbook.")
    host = entity["affected_host"]
    destination_fields = tuple(playbook.entity_mapping.get("destination_fields", ("dest", "dest_ip", "destinationips", "alert_destination", "title")))
    destination_ip = runner.extract_ip(runner.first_value(notable, *destination_fields))
    # Notable macros and new Lab analytics do not always expose _time under
    # the same field name. Prefer the alert time, then bounded rule-health
    # timestamps, before failing the whole investigation. A current-time
    # fallback keeps local persistence possible but is explicitly marked as
    # inferred rather than presented as the event time.
    timestamp = runner.first_value(
        notable,
        "_time", "alert_timestamp", "timestamp", "event_time", "first_seen", "last_seen",
    )
    timestamp_source = "notable"
    if not timestamp:
        timestamp = datetime.now().astimezone().isoformat(timespec="seconds")
        timestamp_source = "inferred-current-time"
        print(
            "[runner] Selected notable has no timestamp field; using current time only for local record bounds.",
            flush=True,
        )
    user = runner.first_value(notable, "user")
    missing = [label for label, value in {"host": host}.items() if not value]
    if missing:
        raise RuntimeError("Selected notable is missing required values: " + ", ".join(missing))
    report = {
        "workflow": playbook.playbook_id,
        "input": {
            "host": host, "destination_ip": destination_ip, "timestamp": timestamp,
            "timestamp_source": timestamp_source, "user": user,
        },
        "assessment": {
            "conclusion": "Autonomous investigation in progress",
            "recommended_disposition": "Undetermined",
            "alert_process_name": runner.first_value(notable, "process_name"),
            "alert_destination": runner.first_value(notable, "alert_destination", "destinationips"),
        },
        "searches": [],
    }
    output = runner.active_output_dir() / f"autonomous-{playbook.playbook_id}-{datetime.now():%Y%m%d-%H%M%S}.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2), encoding="utf-8")
    investigation_id = runner.persist_investigation(report, output)
    print(f"Investigation database ID: {investigation_id}", flush=True)
    return investigation_id, turn_cli.investigation_context(investigation_id), playbook, bootstrap_context, bootstrap_results


def persist_ad_hoc_investigation(input_file: Path | None, pasted_text: str | None, earliest: str | None, latest: str | None) -> tuple[str, dict, service.Playbook, dict, list[runner.SearchResult]]:
    """Create a local investigation from redacted analyst evidence; no ES notable is read or changed."""
    text, source = load_ad_hoc_evidence(input_file, pasted_text)
    records = parse_ad_hoc_records(text, source)
    context, bounded_earliest, bounded_latest = ad_hoc_context(records, text, source, earliest, latest)
    submission = context["ad_hoc_submission"]
    report = {
        "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "workflow": context["workflow"],
        "input": {
            "host": context["host"], "destination_ip": None, "timestamp": bounded_latest,
            "user": context["alert_user"], "investigation_type": "ad_hoc_log_submission",
        },
        "analyst_submitted_evidence": {
            **submission, "time_window": {"earliest": bounded_earliest, "latest": bounded_latest},
            "records": records,
        },
        "assessment": {
            "conclusion": "Ad hoc investigation in progress; no Splunk Cloud ES notable was modified.",
            "recommended_disposition": "Undetermined",
        },
        "searches": [],
    }
    output = runner.active_output_dir() / f"ad-hoc-log-submission-{datetime.now():%Y%m%d-%H%M%S}.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
    investigation_id = runner.persist_investigation(report, output)
    print(f"Investigation database ID: {investigation_id}", flush=True)
    context["id"] = investigation_id
    bootstrap_context = {
        "rule_metadata": {
            "investigation_type": "ad_hoc_log_submission",
            "provenance": "Analyst-submitted evidence is unverified until corroborated through approved Splunk searches.",
            "submission": submission,
            "time_window": {"earliest": bounded_earliest, "latest": bounded_latest},
        },
        "ad_hoc_evidence": records,
    }
    return investigation_id, context, generic_ad_hoc_playbook(), bootstrap_context, []


def run_autonomous_turns(
    investigation_id: str,
    planner_context: dict,
    playbook: service.Playbook,
    model: str,
    foundation_prompt: str,
    initial_results: list[runner.SearchResult],
    *,
    environment: str,
    client: object,
    live: bool = False,
    conclusion_model: str = "",
) -> Path:
    """Execute bounded planner turns, feeding search failures back to the planner."""
    from llm.gateway import InvestigationSession, attach_session, build_provider, reset_session

    provider_name = "mock" if str(model).lower() in {"mock", "offline", "deterministic"} else None
    if provider_name is None and str(model).strip():
        os.environ["GEMINI_MODEL"] = str(model).strip()
        os.environ["LLM_GATEWAY_MODEL"] = str(model).strip()
    session = attach_session(InvestigationSession(investigation_id, provider=build_provider(provider_name)))
    session.ingest("planner_context", planner_context)
    try:
        return _run_autonomous_turns_inner(
            investigation_id, planner_context, playbook, model, foundation_prompt,
            initial_results, environment=environment, client=client, live=live,
            conclusion_model=conclusion_model,
        )
    finally:
        reset_session()


def _run_autonomous_turns_inner(
    investigation_id: str,
    planner_context: dict,
    playbook: service.Playbook,
    model: str,
    foundation_prompt: str,
    initial_results: list[runner.SearchResult],
    *,
    environment: str,
    client: object,
    live: bool = False,
    conclusion_model: str = "",
) -> Path:
    for turn in range(1, playbook.max_auto_queries + 1):
        timeline = service.investigation_timeline(investigation_id)
        print(f"[runner] Requesting Gemini decision for turn {turn}/{playbook.max_auto_queries} (model={model})...", flush=True)
        from llm.query_policy import PolicyViolation

        t_plan = time.monotonic()
        try:
            decision = service.request_autonomous_decision(
                planner_context, timeline, playbook, model, budget_exhausted=False, foundation_prompt=foundation_prompt
            )
        except PolicyViolation as exc:
            print(
                f"[runner] Turn {turn}/{playbook.max_auto_queries} proposal rejected by policy ({exc}); continuing.",
                flush=True,
            )
            planner_context.setdefault("policy_rejections", []).append(str(exc))
            continue
        print(f"[runner] Gemini decision received in {time.monotonic() - t_plan:.1f}s: action={decision.action}", flush=True)
        from llm.gateway import current_session

        session = current_session()
        if session and session.last_usage:
            u = session.last_usage
            tot = session.usage_totals
            cw = tot.get("context_window")
            bd = u.get("prompt_breakdown") or {}
            bd_str = (
                f" mix=foundation:{bd.get('foundation_pct', 0)}%/init:{bd.get('investigation_pct', 0)}%/timeline:{bd.get('timeline_pct', 0)}%"
                if bd else ""
            )
            print(
                "[runner] Token usage (API): "
                f"turn_in={u.get('prompt_tokens', 0)} "
                f"turn_out={u.get('completion_tokens', 0)} "
                f"turn_total={u.get('total_tokens', 0)} "
                f"session_in={tot.get('prompt_tokens', 0)} "
                f"session_out={tot.get('completion_tokens', 0)} "
                f"session_total={tot.get('total_tokens', 0)} "
                f"calls={tot.get('calls', 0)} "
                f"context_window={cw if cw else 'unknown'}{bd_str}",
                flush=True,
            )
        if decision.action == "conclude":
            conclusion = decision.conclusion or {}
            report_path = persist_final_conclusion(investigation_id, initial_results, conclusion, model, "evidence-sufficient")
            display_conclusion(conclusion, report_path)
            return report_path
        if live:
            print(f"\n=== AUTO TURN {turn}/{playbook.max_auto_queries} ===", flush=True)
            print(f"Question: {decision.question_answered or decision.rationale}", flush=True)
        proposal = service.SearchProposal(decision.rationale, decision.spl, decision.earliest, decision.latest, decision.max_rows)
        turn_id = service.propose_turn(investigation_id, proposal, model)
        service.decide_turn(turn_id, "approved", "autonomous-policy")
        try:
            execution = service.execute_approved_turn(
                turn_id,
                display_results=live,
                environment=environment,
                client=client,
            )
        except runner.SearchError as exc:
            print(
                f"[runner] Turn {turn}/{playbook.max_auto_queries} search failed ({exc}); "
                "recording failure in timeline so the planner can narrow the query and continue.",
                flush=True,
            )
            continue
        if live:
            display_delta(decision.question_answered, execution["result_count"])

    timeline = service.investigation_timeline(investigation_id)
    final_model = str(conclusion_model or "").strip() or model
    if final_model != model and str(final_model).lower() not in {"mock", "offline", "deterministic"}:
        from llm.gateway import build_provider, current_session

        os.environ["GEMINI_MODEL"] = final_model
        os.environ["LLM_GATEWAY_MODEL"] = final_model
        sess = current_session()
        if sess is not None:
            sess.provider = build_provider(None)
    print(f"[runner] Query budget exhausted; requesting final Gemini conclusion (model={final_model})...", flush=True)
    conclusion = service.request_autonomous_decision(
        planner_context, timeline, playbook, final_model, budget_exhausted=True, foundation_prompt=foundation_prompt
    )
    if conclusion.action != "conclude":
        raise RuntimeError("Gemini must conclude after the automatic query budget is exhausted.")
    final_conclusion = conclusion.conclusion or {}
    report_path = persist_final_conclusion(investigation_id, initial_results, final_conclusion, final_model, "query-budget-exhausted")
    display_conclusion(final_conclusion, report_path, budget_exhausted=True)
    return report_path


def main() -> int:
    parser = argparse.ArgumentParser(description="Run a policy-gated, autonomous Splunk investigation.")
    parser.add_argument("--environment", choices=list(runner.VALID_ENVIRONMENTS), default=runner.active_environment(), help="Target profile: local (no Splunk), lab, or cloud-es (Cloud ES / cloudes).")
    parser.add_argument("--investigation-id", help="Resume a persisted investigation instead of selecting a live notable.")
    parser.add_argument("--notable-file", type=Path, help="JSON object selected from Incident Review by the local web app.")
    parser.add_argument("--playbook", type=Path, help="Optional registered playbook folder; omit to route from the selected correlation search.")
    evidence = parser.add_argument_group("ad hoc evidence")
    evidence.add_argument("--input-file", type=Path, help="UTF-8 .json, .jsonl, .csv, .txt, or .log evidence file.")
    evidence.add_argument("--paste", help="UTF-8 evidence copied directly on the command line.")
    evidence.add_argument("--earliest", help="Required with --input-file/--paste when evidence lacks ISO-8601 timestamps.")
    evidence.add_argument("--latest", help="Required with --input-file/--paste when evidence lacks ISO-8601 timestamps.")
    parser.add_argument("--model", default="mock", help="Model ID (e.g. mock, gemini-2.5-flash, or configured GEMINI_MODEL / LLM_GATEWAY_MODEL).")
    parser.add_argument("--conclusion-model", default="", help="Optional deeper model ID for final synthesis when query budget is exhausted.")
    parser.add_argument("--thinking-effort", choices=["default", "low", "medium", "high"], default="default", help="Reasoning/thinking effort for supported gateways.")
    parser.add_argument("--live", action="store_true", help="Show SPL, evidence delta, and ten-row samples for each turn.")
    args = parser.parse_args()
    if args.thinking_effort != "default":
        os.environ["GEMINI_THINKING_EFFORT"] = args.thinking_effort
    ad_hoc = bool(args.input_file or args.paste)
    if sum(bool(value) for value in (ad_hoc, args.investigation_id, args.notable_file)) > 1:
        parser.error("Choose only one of ad hoc evidence, --investigation-id, or --notable-file.")
    if args.notable_file and args.playbook:
        parser.error("--notable-file routes only through its registered correlation-search playbook.")
    if bool(args.earliest) != bool(args.latest):
        parser.error("--earliest and --latest must be supplied together.")

    profile = runner.set_active_environment(args.environment)
    storage = runner.storage_backend_info(profile.environment_id)
    splunk_is_connected = runner.splunk_connected(profile.environment_id)
    print(f"[runner] Starting autonomous investigator", flush=True)
    target_url = profile.base_url or "(no Splunk target)"
    print(f"[runner] Environment: {profile.display_name} ({profile.environment_id}) -> {target_url} [{profile.transport}]", flush=True)
    print(f"[runner] Storage backend: {storage['backend']} ({storage['target']})", flush=True)
    print("[runner] Verifying local investigation schema", flush=True)
    service.ensure_schema()
    print("[runner] Investigation schema ready", flush=True)
    bootstrap_context: dict = {}
    bootstrap_results: list[runner.SearchResult] = []
    client = runner.create_splunk_client(
        profile.environment_id,
        max_rows=GLOBAL_POLICY["execution_limits"]["max_rows_per_query"],
        display_results=args.live,
    )
    if ad_hoc:
        print("[runner] Parsing analyst-supplied evidence", flush=True)
        investigation_id, context, playbook, bootstrap_context, bootstrap_results = persist_ad_hoc_investigation(
            args.input_file, args.paste, args.earliest, args.latest
        )
        print("[runner] Ad hoc investigation record created", flush=True)
    elif args.notable_file:
        if not splunk_is_connected:
            raise RuntimeError(
                "Incident Review notables require a Splunk environment. "
                "Switch Target to Lab Lab or Enterprise Cloud ES (cloudes)."
            )
        try:
            selected_notable = json.loads(args.notable_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise RuntimeError("--notable-file must contain one Incident Review notable JSON object.") from exc
        if not isinstance(selected_notable, dict):
            raise RuntimeError("--notable-file must contain one Incident Review notable JSON object.")
        investigation_id, context, playbook, bootstrap_context, bootstrap_results = select_and_persist_investigation(
            client, GLOBAL_POLICY, notable=selected_notable
        )
    elif args.investigation_id:
        if not args.playbook:
            raise RuntimeError("--investigation-id requires --playbook because the selected-notable routing step is skipped.")
        playbook = service.load_playbook(args.playbook / "playbook.json")
        investigation_id = args.investigation_id
        context = turn_cli.investigation_context(investigation_id)
    else:
        investigation_id, context, playbook, bootstrap_context, bootstrap_results = select_and_persist_investigation(client, GLOBAL_POLICY, args.playbook)
    client.max_rows = playbook.max_rows_per_query
    print(f"[runner] Workflow selected: {playbook.playbook_id}", flush=True)
    values = {
        "host": context["host"],
        "destination_ip": context["destination_ip"],
        "user": context.get("alert_user") or "",
        "username": (context.get("alert_user") or "").split("\\")[-1],
        "process_name": context.get("assessment", {}).get("alert_process_name") or "powershell.exe",
        "telemetry_earliest": (runner.parse_timestamp(str(context["alert_timestamp"])) - runner.timedelta(hours=24)).isoformat(timespec="seconds"),
        "telemetry_latest": (runner.parse_timestamp(str(context["alert_timestamp"])) + runner.timedelta(minutes=5)).isoformat(timespec="seconds"),
    }
    initial_results = bootstrap_results[:]
    initial_queries = render_initial_queries(playbook, values)
    target_event_id = str(
        context.get("event_id")
        or (context.get("notable") or {}).get("event_id")
        or ""
    ).strip()
    if splunk_is_connected:
        for idx, query in enumerate(initial_queries, start=1):
            if target_event_id and 'status_label IN ("Resolved", "Closed")' in query.spl and "event_id!=" not in query.spl:
                query = service.SearchProposal(
                    query.rationale,
                    query.spl.replace(
                        '| where status_label IN ("Resolved", "Closed")',
                        f'| where status_label IN ("Resolved", "Closed") | where event_id!={json.dumps(target_event_id)}',
                        1,
                    ),
                    query.earliest,
                    query.latest,
                    query.max_rows,
                )
            print(f"[runner] Running initial query {idx}/{len(initial_queries)}: {query.rationale}", flush=True)
            try:
                service.validate_proposal(query, playbook)
                result = client.search(query.rationale, query.spl, query.earliest, query.latest)
            except (runner.SearchError, ValueError) as exc:
                print(
                    f"[runner] Initial query {idx}/{len(initial_queries)} skipped/failed ({exc}); continuing.",
                    flush=True,
                )
                result = runner.SearchResult(
                    name=query.rationale,
                    spl=query.spl,
                    earliest=query.earliest,
                    latest=query.latest,
                    rows=[],
                )
            initial_results.append(result)
            if args.live:
                display_delta(query.rationale, len(result.rows))
        if profile.environment_id == "cloud-es":
            cmdb_result = collect_cmdb_enrichment(client, context, initial_results)
            if cmdb_result is not None:
                initial_results.append(cmdb_result)
                if args.live:
                    display_delta(cmdb_result.name, len(cmdb_result.rows))
    elif initial_queries:
        print("[runner] Skipping initial Splunk queries (local mode / no Splunk target).", flush=True)
    print(f"[runner] Persisting {len(initial_results)} initial search(es) to local investigation storage", flush=True)
    persist_initial_results(investigation_id, initial_results)
    rule_metadata = bootstrap_context.get("rule_metadata", {"playbook_schedule_context": playbook.rule_schedule_context})
    search_name_hint = str(rule_metadata.get("search_name", "")) if isinstance(rule_metadata, dict) else ""
    sop_path, advisory_sop = runner.find_advisory_sop(search_name_hint) if search_name_hint else (None, "")
    if sop_path:
        print(f"[runner] Loaded advisory SOP: {sop_path.name}", flush=True)
    foundation_prompt = helpers.render_system_prompt(
        FOUNDATION_DIR / "gateway_system_prompt.txt",
        FOUNDATION_DIR / "environment_context.md",
        GLOBAL_POLICY,
        rule_metadata,
        advisory_sop=advisory_sop,
    )
    if not splunk_is_connected:
        print("[runner] Splunk is not selected (local mode). Planner will conclude from pasted evidence only.", flush=True)
        foundation_prompt += (
            "\n\n## Splunk availability\n"
            "Splunk is NOT connected for this run. Do not request SPL queries "
            "(action=query is not available). Conclude from the submitted evidence only. "
            "If corroborating telemetry is required, set recommended_status to Pending and "
            "recommended_disposition to Undetermined.\n"
        )
    else:
        foundation_prompt += (
            f"\n\n## Splunk availability\n"
            f"Read-only Splunk target: {profile.display_name}. "
            "Issue bounded approved SPL only when it is needed to corroborate the alert.\n"
        )
        if profile.environment_id == "cloud-es":
            foundation_prompt += (
                "CMDB enrichment source available on Splunk D: "
                "`index=\"aws_description\" sourcetype=\"aws:metadata\" source=\"*:ec2_instances\"` "
                "(with `| lookup AWSmos.csv MOnumber as OwnerId OUTPUT MOname as OwnerId`) for "
                "Hostname, PrivateIpAddress, InstanceId, OwnerId (Mission Owner), Purpose, ServerFunction, Environment, PlatformDetails, State.Name, and POCs.\n"
            )
    planner_context = {
        **context,
        "turn_zero": bootstrap_context,
        "initial_evidence": initial_evidence_context(initial_results),
        "splunk_connected": splunk_is_connected,
        "splunk_target": profile.display_name,
    }
    if isinstance(planner_context.get("notable"), dict):
        planner_context["notable"] = {
            k: v for k, v in planner_context["notable"].items()
            if k not in {"comment", "disposition_label"}
        }

    run_autonomous_turns(
        investigation_id,
        planner_context,
        playbook,
        args.model,
        foundation_prompt,
        initial_results,
        environment=profile.environment_id,
        client=client,
        live=args.live,
        conclusion_model=args.conclusion_model,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Analyst-approved CLI for testing UI-ready investigation turns."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import investigation_service as service
import splunk_investigator as runner


def investigation_context(investigation_id: str) -> dict:
    raw = runner.psql_execute(
        "SELECT json_build_object('id', id, 'workflow', workflow, 'host', host, 'destination_ip', destination_ip, "
        "'alert_timestamp', alert_timestamp, 'alert_user', alert_user, 'assessment', assessment)::text "
        "FROM investigations WHERE id = :'id'::uuid;",
        {"id": investigation_id},
    )
    if not raw:
        raise ValueError("Investigation ID was not found.")
    return json.loads(raw)


def command_plan(args: argparse.Namespace) -> None:
    context = investigation_context(args.investigation_id)
    playbook = Path(args.playbook)
    if not playbook.is_dir():
        raise ValueError("Playbook folder does not exist.")
    proposal = service.request_gateway_proposal(
        context, service.investigation_timeline(args.investigation_id), runner.playbook_files(playbook), args.model
    )
    turn_id = service.propose_turn(args.investigation_id, proposal, args.model)
    print(json.dumps({"turn_id": turn_id, "state": "proposed", "proposal": proposal.__dict__}, indent=2))


def command_propose(args: argparse.Namespace) -> None:
    proposal = service.SearchProposal(args.rationale, args.spl, args.earliest, args.latest, args.max_rows)
    turn_id = service.propose_turn(args.investigation_id, proposal, "analyst")
    print(json.dumps({"turn_id": turn_id, "state": "proposed", "proposal": proposal.__dict__}, indent=2))


def command_decide(args: argparse.Namespace) -> None:
    service.decide_turn(args.turn_id, args.decision, args.analyst)
    print(f"Turn {args.turn_id} is {args.decision}.")


def command_execute(args: argparse.Namespace) -> None:
    print(json.dumps(service.execute_approved_turn(args.turn_id), indent=2))


def command_timeline(args: argparse.Namespace) -> None:
    print(json.dumps(service.investigation_timeline(args.investigation_id), indent=2))


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(description="Test approval-gated investigation turns.")
    commands = root.add_subparsers(required=True, dest="command")

    plan = commands.add_parser("plan", help="Ask Gemini for one proposed search; does not execute it.")
    plan.add_argument("--investigation-id", required=True)
    plan.add_argument("--playbook", required=True)
    plan.add_argument("--model", choices=list(runner.PLANNER_MODELS), default="mock")
    plan.set_defaults(handler=command_plan)

    propose = commands.add_parser("propose", help="Create an analyst-proposed search; does not execute it.")
    propose.add_argument("--investigation-id", required=True)
    propose.add_argument("--rationale", required=True)
    propose.add_argument("--spl", required=True)
    propose.add_argument("--earliest", required=True)
    propose.add_argument("--latest", required=True)
    propose.add_argument("--max-rows", type=int, default=100)
    propose.set_defaults(handler=command_propose)

    decide = commands.add_parser("decide", help="Approve or reject one proposed turn.")
    decide.add_argument("--turn-id", required=True)
    decide.add_argument("--decision", required=True, choices=["approved", "rejected"])
    decide.add_argument("--analyst", required=True)
    decide.set_defaults(handler=command_decide)

    execute = commands.add_parser("execute", help="Execute one approved turn only.")
    execute.add_argument("--turn-id", required=True)
    execute.set_defaults(handler=command_execute)

    timeline = commands.add_parser("timeline", help="Show ordered investigation turns and results.")
    timeline.add_argument("--investigation-id", required=True)
    timeline.set_defaults(handler=command_timeline)
    return root


def main() -> int:
    service.ensure_schema()
    args = parser().parse_args()
    args.handler(args)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

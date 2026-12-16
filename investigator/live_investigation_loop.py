#!/usr/bin/env python3
"""Live analyst-approved investigation loop for the UI-ready service."""
from __future__ import annotations

import argparse
from pathlib import Path

import investigation_service as service
import investigation_turn_cli as cli
import splunk_investigator as runner


def display_proposal(turn_id: str, proposal: service.SearchProposal) -> None:
    print("\n=== GEMINI PROPOSED NEXT SEARCH ===")
    print(f"Turn ID: {turn_id}")
    print(f"Rationale: {proposal.rationale}")
    print(f"SPL: {proposal.spl}")
    print(f"Window: {proposal.earliest} to {proposal.latest}; row cap: {proposal.max_rows}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Run a visible, approval-gated Gemini investigation loop.")
    parser.add_argument("--investigation-id", required=True)
    parser.add_argument("--playbook", required=True, type=Path)
    parser.add_argument("--model", choices=list(runner.PLANNER_MODELS), default="mock")
    parser.add_argument("--analyst", default="analyst demo")
    parser.add_argument("--max-turns", type=int, default=5)
    args = parser.parse_args()
    if not args.playbook.is_dir():
        raise SystemExit("Playbook folder does not exist.")
    if not 1 <= args.max_turns <= 10:
        raise SystemExit("max-turns must be between 1 and 10.")

    service.ensure_schema()
    context = cli.investigation_context(args.investigation_id)
    if context.get("workflow") != "lotl-outbound":
        raise SystemExit("The visible loop currently supports persisted lotl-outbound investigations only.")
    playbook_files = runner.playbook_files(args.playbook)
    for _ in range(args.max_turns):
        timeline = service.investigation_timeline(args.investigation_id)
        proposal = service.request_gateway_proposal(context, timeline, playbook_files, args.model)
        turn_id = service.propose_turn(args.investigation_id, proposal, args.model)
        display_proposal(turn_id, proposal)
        decision = input("Approve this search? [y/N/stop]: ").strip().lower()
        if decision == "stop":
            print("Investigation loop stopped; proposal remains recorded as proposed.")
            return 0
        if decision not in {"y", "yes"}:
            service.decide_turn(turn_id, "rejected", args.analyst)
            print("Proposal rejected and recorded. Gateway will propose a new search.")
            continue
        service.decide_turn(turn_id, "approved", args.analyst)
        execution = service.execute_approved_turn(turn_id, display_results=True)
        result = execution["result"]
        print("\n=== APPROVED TURN PERSISTED ===")
        print(f"Turn {turn_id} executed with {execution['result_count']} result rows. Full rows are stored in PostgreSQL.")
    print("Maximum turns reached. Review the timeline and request a final Gateway assessment separately.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

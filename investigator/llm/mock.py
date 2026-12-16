"""Deterministic Gemini stand-in for offline tests and local demos.

Returns planner JSON that still uses redacted tokens — never raw identifiers —
so the gateway restore/policy path can be exercised without a network.
"""
from __future__ import annotations

import json
import re
from typing import Any


class MockGeminiProvider:
    name = "mock"

    def __init__(self) -> None:
        self.calls: list[dict[str, str]] = []
        self._turn = 0

    def plan(self, investigation: dict[str, Any], timeline: list[dict[str, Any]], playbook: Any, budget_exhausted: bool = False) -> dict[str, Any]:
        """Use the deterministic planner for structured, policy-gated decisions."""
        from .planner import DeterministicPlanner
        return DeterministicPlanner().plan(investigation, timeline, playbook, budget_exhausted)

    def complete_json(self, system: str, user: str) -> dict[str, Any]:
        self.calls.append({"system": system, "user": user})
        self._assert_no_raw_leak(user)
        self._turn += 1
        budget = '"Budget exhausted: true"' in user or '"budget_exhausted": true' in user.lower()
        if budget or self._turn >= 2:
            return self._conclude(user)
        return self._query(user)

    def _query(self, user: str) -> dict[str, Any]:
        user_token = _first_token(user, "USER") or "[USER_1]"
        host_token = _first_token(user, "HOST") or "[HOST_1]"
        return {
            "action": "query",
            "question_answered": "Which host, authentication source, process, or destination actually used the identifier?",
            "rationale": (
                "Collect bounded Windows logon and process telemetry for the redacted "
                "identifier around last activity. Do not expand indexes."
            ),
            "spl": (
                f'index=Windows (User="{user_token}" OR user="{user_token}" '
                f'OR host="{host_token}") EventCode IN (4624,4625,1,3) '
                "| table _time host User user EventCode Image CommandLine DestinationIp "
                "| sort 0 -_time"
            ),
            "earliest": "-24h",
            "latest": "now",
            "max_rows": 200,
        }

    def _conclude(self, user: str) -> dict[str, Any]:
        user_token = _first_token(user, "USER") or "[USER_1]"
        host_token = _first_token(user, "HOST") or "[HOST_1]"
        ip_token = _first_token(user, "IP") or "[IP_1]"
        return {
            "action": "conclude",
            "conclusion": {
                "verdict": "Inconclusive",
                "confidence": 0.62,
                "recommended_status": "Pending",
                "recommended_disposition": "Undetermined",
                "verdict_summary": (
                    f"Starter identity investigation for {user_token} on {host_token}. "
                    "Raw triggering telemetry was only partially recovered; do not treat "
                    "the notable search-head host as the affected endpoint."
                ),
                "evidence_summary": [
                    f"Notable attributes identifier {user_token} to last activity involving {host_token}.",
                    f"Destination observed in evidence: {ip_token}.",
                    "Windows EventCode 4624/1/3 context was collected within the bounded window.",
                ],
                "evidence_gaps": [
                    "InactiveDays/lastTime source analytic logic was not independently confirmed in this mock run.",
                ],
                "closure_note": (
                    f"Investigated Access - Inactive Account Usage for {user_token} on {host_token}. "
                    f"Observed destination {ip_token}. Starter contract: leave as Undetermined pending "
                    "raw trigger confirmation. No Splunk notable status was changed."
                ),
                "tuning_recommendation": (
                    "Do not suppress this identifier until identity normalization is validated; "
                    "compact hex MAC-like values may bypass colon-separated filters."
                ),
            },
        }

    @staticmethod
    def _assert_no_raw_leak(user: str) -> None:
        # Guard the mock itself: if the gateway ever hands us a raw sample identity
        # from the demo fixture, fail loudly.
        forbidden = (
            "user.test", "wks-lab-0142", "192.0.2.91", "1234567890",
            "analyst.test", "supersecret", "A1B2C3D4E5F6",
        )
        lowered = user.casefold()
        for item in forbidden:
            if item.casefold() in lowered:
                raise AssertionError(f"Mock Gemini received raw identifier {item!r}")


def _first_token(text: str, kind: str) -> str | None:
    match = re.search(rf"\[{kind}_\d+\]", text)
    return match.group(0) if match else None


def dumps(payload: Any) -> str:
    return json.dumps(payload)

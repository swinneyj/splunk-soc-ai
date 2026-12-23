"""Investigation session: redact -> Gemini -> policy -> local restore -> wipe."""
from __future__ import annotations

import json
import os
import uuid
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from .api_gateway import ApiGatewayProvider, api_gateway_configured
from .gemini import GeminiProvider, api_key_configured
from .mock import MockGeminiProvider
from .query_policy import PolicyViolation, validate_decision_payload, validate_spl
from .redaction import redact_payload, scan_unredacted_patterns, summarize_redaction
from .staging import EncryptedStaging
from .token_vault import TokenVault

SYSTEM_PROMPT = """You are a SOC investigation agent operating read-only against Splunk.
Return JSON only. Never ask for, guess, or echo original usernames, hostnames, IP addresses,
EDIPIs, emails, MAC addresses, secrets, or token mappings. Use only the placeholder tokens
already present in the evidence (for example [USER_1], [HOST_1], [IP_1]).
Return action=query with question_answered, rationale, spl, earliest, latest, max_rows
or action=conclude with conclusion containing verdict, verdict_summary, confidence,
evidence_summary, evidence_gaps, recommended_status, recommended_disposition,
closure_note, and tuning_recommendation.
Do not put earliest= or latest= inside SPL. Do not use index=*. Do not use write commands.
Conclude when required questions are answered or budget_exhausted is true.
"""

_SESSION: ContextVar["InvestigationSession | None"] = ContextVar("investigation_session", default=None)


class LLMProvider(Protocol):
    name: str
    def complete_json(self, system: str, user: str) -> dict[str, Any]: ...


def build_provider(name: str | None = None) -> LLMProvider:
    provider = (name or os.environ.get("INVESTIGATOR_LLM_PROVIDER") or "").strip().lower()
    if not provider:
        if api_gateway_configured():
            provider = "api_gateway"
        elif api_key_configured():
            provider = "gemini"
        else:
            provider = "mock"
    if provider in {"mock", "deterministic", "offline"}:
        return MockGeminiProvider()
    if provider == "api_gateway":
        return ApiGatewayProvider()
    if provider == "gemini":
        return GeminiProvider()
    raise ValueError(f"Unsupported LLM provider: {provider}")


@dataclass
class GatewayDecision:
    action: str
    question_answered: str = ""
    rationale: str = ""
    spl: str = ""
    earliest: str = ""
    latest: str = ""
    max_rows: int = 200
    conclusion: dict[str, Any] | None = None
    redacted_request: dict[str, Any] | None = None
    redacted_response: dict[str, Any] | None = None
    provider: str = ""
    usage: dict[str, Any] | None = None
    repair_attempts: int = 0


class InvestigationSession:
    def __init__(
        self,
        investigation_id: str | None = None,
        *,
        provider: LLMProvider | None = None,
        staging_root: Path | None = None,
    ) -> None:
        self.investigation_id = investigation_id or str(uuid.uuid4())
        self.provider = provider or build_provider()
        self.vault = TokenVault(self.investigation_id)
        self.staging = EncryptedStaging(self.investigation_id, root=staging_root)
        self.closed = False
        self.trace: list[dict[str, Any]] = []
        self.last_usage: dict[str, Any] | None = None
        self.usage_totals: dict[str, Any] = {
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "total_tokens": 0,
            "calls": 0,
            "last_prompt_tokens": 0,
            "last_completion_tokens": 0,
            "last_total_tokens": 0,
            "context_window": None,
        }

    def ingest(self, name: str, payload: Any) -> Any:
        self._ensure_open()
        self.staging.put_json(name, payload)
        redacted = redact_payload(payload, self.vault)
        self.trace.append({
            "event": "ingest",
            "name": name,
            "token_count": len(self.vault.tokens()),
            "kinds": summarize_redaction(self.vault).kinds,
        })
        return redacted

    def request_decision(
        self,
        investigation: dict[str, Any],
        timeline: list[dict[str, Any]],
        playbook: Any,
        budget_exhausted: bool = False,
        foundation_prompt: str = "",
        max_repair_attempts: int = 1,
    ) -> GatewayDecision:
        self._ensure_open()
        contract = {
            "playbook_id": getattr(playbook, "playbook_id", ""),
            "rule_schedule_context": getattr(playbook, "rule_schedule_context", ""),
            "allowed_indexes": list(getattr(playbook, "allowed_indexes", ())),
            "allowed_lookups": list(getattr(playbook, "allowed_lookups", ())),
            "max_auto_queries": getattr(playbook, "max_auto_queries", 5),
            "max_rows_per_query": getattr(playbook, "max_rows_per_query", 200),
            "required_questions": list(getattr(playbook, "required_questions", ())),
            "conclusion_criteria": getattr(playbook, "conclusion_criteria", ""),
        }
        compact_inv, compact_tl = _compact_for_prompt(investigation, timeline)
        raw_bundle = {"contract": contract, "investigation": compact_inv, "timeline": compact_tl}
        redacted_bundle = redact_payload(redact_payload(raw_bundle, self.vault), self.vault)
        safe_foundation = self.vault.mask(foundation_prompt) if foundation_prompt else ""

        def _build_prompt(bundle: dict[str, Any], foundation: str) -> str:
            return (
                (foundation + "\n\n" if foundation else "")
                + f"Playbook contract: {json.dumps(bundle['contract'])}\n"
                + f"Budget exhausted: {json.dumps(budget_exhausted)}\n"
                + f"Investigation: {json.dumps(bundle['investigation'], default=str)}\n"
                + f"Evidence timeline: {json.dumps(bundle['timeline'], default=str)}"
            )

        user_prompt = _build_prompt(redacted_bundle, safe_foundation)
        try:
            self._assert_bundle_safe(redacted_bundle, safe_foundation)
        except PolicyViolation:
            # Auto-heal non-secret identifier leaks (e.g. a newly discovered USER/HOST)
            # by masking all string values with the completed vault before re-checking.
            redacted_bundle = _mask_string_values(redacted_bundle, self.vault)
            safe_foundation = self.vault.mask(safe_foundation) if safe_foundation else ""
            user_prompt = _build_prompt(redacted_bundle, safe_foundation)
            self._assert_bundle_safe(redacted_bundle, safe_foundation)
        redacted_investigation = redacted_bundle["investigation"]
        redacted_timeline = redacted_bundle["timeline"]
        self._assert_no_unredacted_patterns(json.dumps(redacted_investigation, default=str))
        self._assert_no_unredacted_patterns(json.dumps(redacted_timeline, default=str))

        max_repairs = max(0, min(int(max_repair_attempts), 2))
        attempt_prompt = user_prompt
        repair_count = 0
        raw_response: dict[str, Any] = {}
        action = ""
        restored_spl = ""
        usage: Any = None
        for attempt in range(max_repairs + 1):
            try:
                if hasattr(self.provider, "plan"):
                    raw_response = self.provider.plan(
                        redacted_investigation, redacted_timeline, playbook, budget_exhausted
                    )
                else:
                    raw_response = self.provider.complete_json(SYSTEM_PROMPT, attempt_prompt)
            except Exception as exc:
                msg = str(exc)
                is_json_error = isinstance(exc, json.JSONDecodeError) or "json" in msg.lower()
                if is_json_error and attempt < max_repairs and not hasattr(self.provider, "plan"):
                    repair_count += 1
                    self.trace.append({
                        "event": "repair_attempt",
                        "attempt": repair_count,
                        "reason": msg[:300],
                    })
                    attempt_prompt = (
                        user_prompt
                        + f"\n\nCORRECTION REQUIRED: Your previous response could not be parsed ({msg[:300]}). "
                        "Return a single valid JSON object only."
                    )
                    continue
                raise

            usage = getattr(self.provider, "last_usage", None)
            if self.usage_totals["context_window"] is None and hasattr(self.provider, "fetch_context_window"):
                cw = self.provider.fetch_context_window()
                if cw:
                    self.usage_totals["context_window"] = cw
            if isinstance(usage, dict):
                self.last_usage = dict(usage)
                self.usage_totals["calls"] += 1
                self.usage_totals["last_prompt_tokens"] = int(usage.get("prompt_tokens") or 0)
                self.usage_totals["last_completion_tokens"] = int(usage.get("completion_tokens") or 0)
                self.usage_totals["last_total_tokens"] = int(usage.get("total_tokens") or 0)
                self.usage_totals["prompt_tokens"] += self.usage_totals["last_prompt_tokens"]
                self.usage_totals["completion_tokens"] += self.usage_totals["last_completion_tokens"]
                self.usage_totals["total_tokens"] += self.usage_totals["last_total_tokens"]

            # Never retry if the model output itself contains raw vault values.
            self._assert_model_safe(json.dumps(raw_response, default=str))

            try:
                validate_decision_payload(raw_response, playbook)
                action = str(raw_response.get("action", "")).lower()
                if budget_exhausted and action != "conclude":
                    raise PolicyViolation(
                        "Budget is exhausted; action must be 'conclude' with a conclusion object."
                    )
                if action == "query":
                    restored_spl = self.vault.restore_for_spl(str(raw_response.get("spl", "")))
                    validate_spl(
                        restored_spl,
                        allowed_indexes=getattr(playbook, "allowed_indexes", ()),
                        allowed_lookups=getattr(playbook, "allowed_lookups", ()),
                        max_rows=int(raw_response.get("max_rows") or getattr(playbook, "max_rows_per_query", 200)),
                        playbook_max_rows=int(getattr(playbook, "max_rows_per_query", 200)),
                    )
                break
            except (PolicyViolation, ValueError) as exc:
                if attempt >= max_repairs or hasattr(self.provider, "plan"):
                    raise
                repair_count += 1
                reason = str(exc)[:400]
                self.trace.append({
                    "event": "repair_attempt",
                    "attempt": repair_count,
                    "reason": reason,
                })
                budget_hint = (
                    " Return action='conclude' with the required conclusion fields."
                    if budget_exhausted
                    else ""
                )
                attempt_prompt = (
                    user_prompt
                    + f"\n\nCORRECTION REQUIRED: Your previous response was rejected because: {reason}."
                    + " Return a corrected JSON object using only placeholder tokens already present in the evidence."
                    + budget_hint
                )

        prompt_breakdown = _prompt_size_breakdown(
            safe_foundation,
            redacted_bundle["contract"],
            redacted_investigation,
            redacted_timeline,
        )
        if isinstance(self.last_usage, dict):
            self.last_usage["prompt_breakdown"] = prompt_breakdown
        decision = GatewayDecision(
            action=action,
            redacted_request={"system": SYSTEM_PROMPT, "user": attempt_prompt},
            redacted_response=raw_response,
            provider=getattr(self.provider, "name", "unknown"),
            usage=dict(usage) if isinstance(usage, dict) else None,
            repair_attempts=repair_count,
        )
        if action == "query":
            decision.question_answered = str(raw_response.get("question_answered", ""))
            decision.rationale = str(raw_response.get("rationale", ""))
            decision.spl = restored_spl
            decision.earliest = str(raw_response.get("earliest", ""))
            decision.latest = str(raw_response.get("latest", ""))
            decision.max_rows = int(raw_response.get("max_rows") or getattr(playbook, "max_rows_per_query", 200))
        else:
            conclusion = dict(raw_response.get("conclusion") or {})
            # Restore identifiers only into analyst-local conclusion fields
            # (closure note and tuning recommendation). Gemini never receives
            # raw identifiers; restoration happens strictly in memory locally.
            if "closure_note" in conclusion:
                conclusion["closure_note"] = self.vault.restore(str(conclusion["closure_note"]))
            if "tuning_recommendation" in conclusion:
                conclusion["tuning_recommendation"] = self.vault.restore(str(conclusion["tuning_recommendation"]))
            decision.conclusion = conclusion
        self.trace.append({
            "event": "decision",
            "turn": sum(1 for item in self.trace if item.get("event") == "decision") + 1,
            "action": decision.action,
            "provider": decision.provider,
            "model": getattr(getattr(self.provider, "config", None), "model", ""),
            "token_count": len(self.vault.tokens()),
            "kinds": summarize_redaction(self.vault).kinds,
            "repair_attempts": repair_count,
            "usage": dict(usage) if isinstance(usage, dict) else None,
            "redacted_request": {"system": SYSTEM_PROMPT, "user": attempt_prompt},
            "redacted_response": raw_response,
        })
        return decision

    def wire_audit(self) -> dict[str, Any]:
        """Return the exact redacted payloads sent to and received from the model."""
        turns = [
            {
                "turn": item.get("turn"),
                "action": item.get("action"),
                "provider": item.get("provider"),
                "model": item.get("model"),
                "usage": item.get("usage"),
                "redacted_request": item.get("redacted_request"),
                "redacted_response": item.get("redacted_response"),
            }
            for item in self.trace
            if item.get("event") == "decision"
        ]
        summary = summarize_redaction(self.vault)
        return {
            "investigation_id": self.investigation_id,
            "redaction_summary": {
                "token_count": len(self.vault.tokens()),
                "kinds": summary.kinds,
            },
            "usage_totals": dict(self.usage_totals),
            "wire_turns": turns,
        }

    def suggest_queries(
        self,
        investigation: dict[str, Any],
        playbook: Any,
        timeline: list[dict[str, Any]] | None = None,
        limit: int = 5,
    ) -> list[dict[str, Any]]:
        """Return policy-validated SPL suggestions with local-only identifier restore."""
        self._ensure_open()
        from .planner import suggest_queries as build_suggestions

        redacted_investigation = redact_payload(investigation, self.vault)
        redacted_timeline = redact_payload(timeline or [], self.vault)
        suggestions = build_suggestions(redacted_investigation, playbook, redacted_timeline, limit=limit)
        return [
            {**item, "redacted_spl": item["spl"], "spl": self.vault.restore(item["spl"])}
            for item in suggestions
        ]

    def restore_for_splunk(self, spl: str) -> str:
        """Local-only: put real identifiers back into SPL before Splunk REST."""
        self._ensure_open()
        return self.vault.restore_for_spl(spl)

    def restore_closure(self, text: str) -> str:
        self._ensure_open()
        return self.vault.restore(text)

    def close(self) -> None:
        if self.closed:
            return
        self.vault.close()
        self.staging.wipe()
        self.closed = True
        self.trace.append({"event": "closed", "staging_exists": self.staging.directory.exists()})

    def _assert_bundle_safe(self, bundle: Any, safe_foundation: str = "") -> None:
        texts: list[str] = [safe_foundation] if safe_foundation else []

        def _collect(node: Any) -> None:
            if isinstance(node, str):
                texts.append(node)
            elif isinstance(node, (list, tuple, set)):
                for item in node:
                    _collect(item)
            elif isinstance(node, dict):
                for val in node.values():
                    _collect(val)
            elif node is not None and not isinstance(node, (int, float, bool)):
                texts.append(str(node))

        _collect(bundle)
        self._assert_model_safe("\n".join(texts))

    def _assert_model_safe(self, text: str) -> None:
        leaked_pairs = self.vault.leaked_tokens(text)
        if leaked_pairs:
            leaked = list(dict.fromkeys(k for k, _ in leaked_pairs))
            tokens = [t for _, t in leaked_pairs[:5]]
            raise PolicyViolation(
                "Refusing to send raw identifiers or secrets to the model "
                f"(leaked kinds: {', '.join(leaked)}; tokens: {', '.join(tokens)})."
            )
        # Token mapping values must never appear, and the map itself is not serialised.
        if '"token_to_value"' in text or "token_vault" in text.casefold():
            raise PolicyViolation("Refusing to send token vault contents to the model.")

    def _assert_no_unredacted_patterns(self, text: str) -> None:
        leaked = scan_unredacted_patterns(text)
        if leaked:
            raise PolicyViolation(
                "Refusing to send unredacted sensitive patterns to the model "
                f"(detected kinds: {', '.join(leaked)})."
            )

    def _ensure_open(self) -> None:
        if self.closed:
            raise RuntimeError("Investigation session is closed and staging was wiped.")


_NOISY_SPLUNK_FIELDS = {
    "_bkt", "_cd", "_indextime", "_serial", "_si", "_subsecond", "_kv",
    "punct", "linecount", "splunk_server", "splunk_server_group",
    "eventtype", "tag", "timestartpos", "timeendpos", "event_hash",
    "date_hour", "date_mday", "date_minute", "date_month", "date_second",
    "date_wday", "date_year", "date_zone",
}


def _compact_rows(
    rows: list[Any],
    *,
    max_rows: int = 15,
    max_raw_len: int = 400,
    max_field_len: int = 600,
    drop_raw_when_structured: bool = True,
    drop_raw: bool = False,
) -> list[Any]:
    """Collapse truly identical log rows, drop duplicate _raw on structured events, and trim long strings."""
    compacted: list[dict[str, Any]] = []
    seen_sig: dict[tuple[tuple[str, Any], ...], int] = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        cleaned: dict[str, Any] = {}
        structured_fields = 0
        raw_value: str | None = None
        for k, v in row.items():
            ks = str(k)
            if v is None or v == "" or ks in _NOISY_SPLUNK_FIELDS or ks.startswith("tag::"):
                continue
            if ks == "_raw" and isinstance(v, str):
                raw_value = v
                continue
            if ks not in {"_time", "_repeat_count"}:
                structured_fields += 1
            if isinstance(v, str) and len(v) > max_field_len:
                cleaned[k] = v[:max_field_len] + "...(truncated)"
            else:
                cleaned[k] = v
        if raw_value is not None and not drop_raw and not (drop_raw_when_structured and structured_fields >= 4):
            if len(raw_value) > max_raw_len:
                cleaned["_raw"] = raw_value[:max_raw_len] + "...(truncated)"
            else:
                cleaned["_raw"] = raw_value
        sig = tuple(
            sorted(
                (
                    k,
                    json.dumps(v, sort_keys=True, default=str) if isinstance(v, (dict, list)) else v,
                )
                for k, v in cleaned.items()
                if k != "_time"
            )
        )
        if sig and sig in seen_sig:
            idx = seen_sig[sig]
            compacted[idx]["_repeat_count"] = compacted[idx].get("_repeat_count", 1) + 1
            continue
        if sig:
            seen_sig[sig] = len(compacted)
        compacted.append(cleaned)
        if len(compacted) >= max_rows:
            break
    return compacted


def _prompt_size_breakdown(foundation: str, contract: Any, investigation: Any, timeline: Any) -> dict[str, Any]:
    f_len = len(foundation or "")
    c_len = len(json.dumps(contract, default=str))
    i_len = len(json.dumps(investigation, default=str))
    t_len = len(json.dumps(timeline, default=str))
    total = max(1, f_len + c_len + i_len + t_len)
    return {
        "foundation_pct": round(f_len * 100 / total),
        "contract_pct": round(c_len * 100 / total),
        "investigation_pct": round(i_len * 100 / total),
        "timeline_pct": round(t_len * 100 / total),
        "total_chars": f_len + c_len + i_len + t_len,
    }


def _compact_for_prompt(investigation: Any, timeline: list[Any]) -> tuple[Any, list[Any]]:
    """Reduce prompt token growth across turns without dropping distinct forensic evidence."""
    init_max = 12 if len(timeline) < 3 else 6
    if isinstance(investigation, dict) and isinstance(investigation.get("initial_evidence"), list):
        compact_init = []
        for item in investigation["initial_evidence"]:
            if not isinstance(item, dict):
                compact_init.append(item)
                continue
            rc = int(item.get("result_count") or 0)
            if rc == 0:
                empty_entry: dict[str, Any] = {
                    "name": item.get("name"),
                    "result_count": 0,
                }
                for meta_key in ("spl", "earliest", "latest"):
                    if item.get(meta_key):
                        empty_entry[meta_key] = item[meta_key]
                compact_init.append(empty_entry)
            else:
                rows = item.get("rows") or []
                compacted_rows = _compact_rows(rows, max_rows=init_max)
                entry_copy = {
                    **item,
                    "rows": compacted_rows,
                }
                if len(rows) > len(compacted_rows):
                    entry_copy["rows_omitted"] = len(rows) - len(compacted_rows)
                compact_init.append(entry_copy)
        investigation = {**investigation, "initial_evidence": compact_init}

    compact_tl: list[Any] = []
    total_turns = len(timeline)
    for idx, entry in enumerate(timeline):
        if not isinstance(entry, dict):
            compact_tl.append(entry)
            continue
        is_recent = idx >= max(0, total_turns - 2)
        rows_key = "results" if isinstance(entry.get("results"), list) else (
            "rows" if isinstance(entry.get("rows"), list) else None
        )
        if rows_key is not None:
            rows = entry[rows_key]
            if len(rows) == 0:
                trimmed = {k: v for k, v in entry.items() if k not in {"rows", "results", "fields"}}
            elif is_recent:
                compacted_rows = _compact_rows(rows, max_rows=15)
                trimmed = {**entry, rows_key: compacted_rows}
                if len(rows) > len(compacted_rows):
                    trimmed["total_rows"] = len(rows)
                    trimmed["rows_omitted"] = len(rows) - len(compacted_rows)
            else:
                compacted_rows = _compact_rows(
                    rows, max_rows=6, max_field_len=400, drop_raw=True
                )
                trimmed = {
                    **entry,
                    rows_key: compacted_rows,
                    "older_turn_compacted": True,
                }
                if len(rows) > len(compacted_rows):
                    trimmed["total_rows"] = len(rows)
                    trimmed["rows_omitted"] = len(rows) - len(compacted_rows)
            compact_tl.append(trimmed)
        else:
            compact_tl.append(entry)
    return investigation, compact_tl


def _mask_string_values(payload: Any, vault: TokenVault) -> Any:
    if isinstance(payload, str):
        return vault.mask(payload)
    if isinstance(payload, (list, tuple, set)):
        return [_mask_string_values(item, vault) for item in payload]
    if isinstance(payload, dict):
        return {key: _mask_string_values(value, vault) for key, value in payload.items()}
    return vault.mask(str(payload)) if payload is not None and not isinstance(payload, (int, float, bool)) else payload


def attach_session(session: InvestigationSession) -> InvestigationSession:
    _SESSION.set(session)
    return session


def current_session() -> InvestigationSession | None:
    return _SESSION.get()


def reset_session() -> None:
    session = _SESSION.get()
    if session is not None and not session.closed:
        session.close()
    _SESSION.set(None)

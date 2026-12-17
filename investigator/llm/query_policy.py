"""Read-only SPL policy gate. Gemini cannot bypass this."""
from __future__ import annotations

import re
from typing import Any, Iterable

BLOCKED_SPL_COMMANDS = (
    "collect", "outputlookup", "outputcsv", "delete", "sendemail",
    "script", "run", "map", "output", "dump",
)
BLOCKED_PATTERNS = (
    re.compile(r"index\s*=\s*\*", re.IGNORECASE),
    re.compile(r"index\s*=\s*\\?\*", re.IGNORECASE),
)
INLINE_TIME = re.compile(r"\bearliest\s*=|\blatest\s*=", re.IGNORECASE)


class PolicyViolation(ValueError):
    """Raised when a model-proposed search violates the read-only contract."""


def validate_spl(
    spl: str,
    *,
    allowed_indexes: Iterable[str] | None = None,
    allowed_lookups: Iterable[str] | None = None,
    max_rows: int | None = None,
    playbook_max_rows: int | None = None,
) -> str:
    text = (spl or "").strip()
    if not text:
        raise PolicyViolation("A proposed search must include SPL.")
    if INLINE_TIME.search(text):
        raise PolicyViolation("SPL must not contain inline earliest/latest; use proposal bounds.")
    normalized = text.lower().replace(" ", "")
    if "index=*" in normalized:
        raise PolicyViolation("Unbounded index=* searches are prohibited.")
    for pattern in BLOCKED_PATTERNS:
        if pattern.search(text):
            raise PolicyViolation("Unbounded index=* searches are prohibited.")
    for command in BLOCKED_SPL_COMMANDS:
        if re.search(rf"(?:^|\|)\s*{re.escape(command)}\b", text, re.IGNORECASE):
            raise PolicyViolation(f"Blocked SPL command: {command}.")
    named_indexes = [item.lower() for item in re.findall(r"\bindex\s*=\s*([\w.-]+)", text, re.IGNORECASE)]
    lookups = re.findall(r"\binputlookup\s+([^\s|]+)", text, re.IGNORECASE)
    if not named_indexes and not lookups and "`notable`" not in text.lower():
        raise PolicyViolation("A proposed search must name an approved index or inputlookup.")
    if allowed_indexes:
        allowed = {item.lower() for item in allowed_indexes}
        unknown = [item for item in named_indexes if item not in allowed]
        if unknown:
            raise PolicyViolation("SPL names indexes outside the playbook allowlist: " + ", ".join(unknown))
    if allowed_lookups and lookups:
        allowed_lu = {item.lower() for item in allowed_lookups}
        unknown_lu = [item for item in lookups if item.lower() not in allowed_lu]
        if unknown_lu:
            raise PolicyViolation("SPL names lookups outside the playbook allowlist: " + ", ".join(unknown_lu))
    if max_rows is not None and playbook_max_rows is not None and max_rows > playbook_max_rows:
        raise PolicyViolation(f"max_rows {max_rows} exceeds playbook cap {playbook_max_rows}.")
    return text


def validate_decision_payload(payload: dict[str, Any], playbook: Any) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise PolicyViolation("Model response must be a JSON object.")
    action = str(payload.get("action", "")).lower()
    if action not in {"query", "conclude"}:
        raise PolicyViolation("Model response action must be query or conclude.")
    if action == "query":
        is_generated = bool(getattr(playbook, "generated", False)) or str(
            getattr(playbook, "playbook_id", "")
        ).startswith("generated_")
        validate_spl(
            str(payload.get("spl", "")),
            allowed_indexes=() if is_generated else getattr(playbook, "allowed_indexes", ()),
            allowed_lookups=getattr(playbook, "allowed_lookups", ()),
            max_rows=int(payload.get("max_rows") or getattr(playbook, "max_rows_per_query", 200)),
            playbook_max_rows=int(getattr(playbook, "max_rows_per_query", 200)),
        )
    return payload

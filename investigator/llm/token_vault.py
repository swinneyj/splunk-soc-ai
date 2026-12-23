"""Per-investigation identifier vault.

The mapping is process-local, never logged, and never included in Gemini
requests. Tokens are opaque labels such as [USER_1].
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from threading import RLock
from typing import Any


TOKEN_TYPES = ("USER", "HOST", "IP", "EDIPI", "EMAIL", "SECRET", "MAC", "OTHER")
TOKEN_PLACEHOLDER_RE = re.compile(
    r"^\[(?:USER|HOST|IP|EDIPI|EMAIL|SECRET|MAC|OTHER)_\d+\]$"
)


def _compiled_value_pattern(record: "TokenRecord") -> re.Pattern[str]:
    """Build a boundary-aware regex so short tokens never corrupt unrelated values."""
    escaped = re.escape(record.value)
    if record.kind in {"USER", "HOST", "EMAIL"}:
        prefix = r"(?<![A-Za-z0-9])" if re.match(r"^[A-Za-z0-9]", record.value) else ""
        suffix = r"(?![A-Za-z0-9])" if re.search(r"[A-Za-z0-9]$", record.value) else ""
        return re.compile(f"{prefix}{escaped}{suffix}", flags=re.IGNORECASE)
    if record.kind == "IP":
        return re.compile(rf"(?<![0-9A-Fa-f:.]){escaped}(?![0-9A-Fa-f:.])", flags=re.IGNORECASE)
    if record.kind == "EDIPI":
        return re.compile(rf"(?<!\d){escaped}(?!\d)")
    if record.kind == "MAC":
        return re.compile(rf"(?<![0-9A-Fa-f]){escaped}(?![0-9A-Fa-f])", flags=re.IGNORECASE)
    return re.compile(escaped)


def _escape_spl_value(value: str) -> str:
    """Neutralize control chars and quote breakouts when restoring into SPL."""
    cleaned = value.replace("\r", " ").replace("\n", " ").replace("\x00", "")
    return cleaned.replace("\\", "\\\\").replace('"', '\\"')


@dataclass(frozen=True)
class TokenRecord:
    token: str
    kind: str
    value: str


class TokenVault:
    def __init__(self, investigation_id: str) -> None:
        if not investigation_id:
            raise ValueError("investigation_id is required")
        self.investigation_id = investigation_id
        self._lock = RLock()
        self._value_to_token: dict[tuple[str, str], str] = {}
        self._token_to_value: dict[str, TokenRecord] = {}
        self._counters: dict[str, int] = {kind: 0 for kind in TOKEN_TYPES}
        self._closed = False

    def intern(self, kind: str, value: str) -> str:
        kind = kind.upper()
        if kind not in TOKEN_TYPES:
            kind = "OTHER"
        text = str(value)
        if not text:
            return text
        if TOKEN_PLACEHOLDER_RE.match(text.strip()):
            return text.strip()
        key = (kind, text.casefold() if kind in {"USER", "HOST", "EMAIL"} else text)
        with self._lock:
            self._ensure_open()
            existing = self._value_to_token.get(key)
            if existing:
                return existing
            self._counters[kind] = self._counters.get(kind, 0) + 1
            token = f"[{kind}_{self._counters[kind]}]"
            record = TokenRecord(token=token, kind=kind, value=text)
            self._value_to_token[key] = token
            self._token_to_value[token] = record
            return token

    def mask(self, text: str) -> str:
        """Replace already-interned raw values that appear in free text/SPL."""
        if not text:
            return text
        import re
        with self._lock:
            self._ensure_open()
            masked = str(text)
            records = sorted(self._token_to_value.values(), key=lambda rec: len(rec.value), reverse=True)
            for record in records:
                if not record.value:
                    continue
                if record.kind == "SECRET":
                    masked = masked.replace(record.value, record.token)
                else:
                    masked = _compiled_value_pattern(record).sub(
                        lambda _m, tok=record.token: tok,
                        masked,
                    )
            return masked

    def restore(self, text: str) -> str:
        if not text:
            return text
        with self._lock:
            self._ensure_open()
            restored = str(text)
            # Longest token first so [USER_12] is not clobbered by [USER_1].
            for token in sorted(self._token_to_value, key=len, reverse=True):
                restored = restored.replace(token, self._token_to_value[token].value)
            return restored

    def restore_for_spl(self, text: str) -> str:
        """Restore placeholders for SPL execution while escaping quote/control breakouts."""
        if not text:
            return text
        with self._lock:
            self._ensure_open()
            restored = str(text)
            for token in sorted(self._token_to_value, key=len, reverse=True):
                if token in restored:
                    restored = restored.replace(token, _escape_spl_value(self._token_to_value[token].value))
            return restored

    def restore_payload(self, payload: Any) -> Any:
        if isinstance(payload, str):
            return self.restore(payload)
        if isinstance(payload, list):
            return [self.restore_payload(item) for item in payload]
        if isinstance(payload, dict):
            return {key: self.restore_payload(value) for key, value in payload.items()}
        return payload

    def tokens(self) -> tuple[str, ...]:
        with self._lock:
            return tuple(self._token_to_value)

    def mapping_for_audit(self) -> dict[str, str]:
        """Return token -> kind only. Values are never included."""
        with self._lock:
            self._ensure_open()
            return {token: record.kind for token, record in self._token_to_value.items()}

    def leaked_tokens(self, text: str) -> tuple[tuple[str, str], ...]:
        """Return (kind, opaque_token) pairs whose raw values appear in text. Raw values are never returned."""
        if not text:
            return ()
        # Never match inside already-redacted opaque tokens such as [USER_17] or [HOST_1].
        scrubbed = re.sub(r"\[[A-Z]+_\d+\]", " ", text)
        found: list[tuple[str, str]] = []
        with self._lock:
            for record in self._token_to_value.values():
                if not record.value:
                    continue
                if record.kind == "SECRET":
                    hit = record.value in scrubbed
                else:
                    hit = bool(_compiled_value_pattern(record).search(scrubbed))
                if hit:
                    found.append((record.kind, record.token))
        return tuple(found)

    def leaked_kinds(self, text: str) -> tuple[str, ...]:
        """Return token kinds whose raw values still appear in text. Values are not returned."""
        kinds: list[str] = []
        for kind, _token in self.leaked_tokens(text):
            if kind not in kinds:
                kinds.append(kind)
        return tuple(kinds)

    def contains_raw_identifier(self, text: str) -> bool:
        return bool(self.leaked_kinds(text))

    def close(self) -> None:
        with self._lock:
            self._value_to_token.clear()
            self._token_to_value.clear()
            self._counters = {kind: 0 for kind in TOKEN_TYPES}
            self._closed = True

    def _ensure_open(self) -> None:
        if self._closed:
            raise RuntimeError("Token vault was wiped at investigation close.")

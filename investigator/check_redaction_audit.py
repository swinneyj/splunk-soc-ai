#!/usr/bin/env python3
"""Offline audit script to verify no raw identifiers leaked in Gemini wire audits.

Usage:
    python investigator/check_redaction_audit.py
    python investigator/check_redaction_audit.py path/to/report.gemini_redacted_audit.json
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from llm.redaction import (  # noqa: E402
    BEARER_RE,
    DOMAIN_USER_RE,
    EDIPI_RE,
    EMAIL_RE,
    FQDN_RE,
    HOSTNAME_RE,
    IPV4_RE,
    LOG_HOST_ASSIGN_RE,
    LOG_USER_ASSIGN_RE,
    LOG_USER_PHRASE_RE,
    PEM_RE,
    SECRET_ASSIGN_RE,
    SYSLOG_HOST_RE,
    UNIX_HOME_RE,
    WINDOWS_PROFILE_RE,
    _field_kind,
    _is_redactable_user,
)


_DOC_DOMAINS = {"cdn.oneget.org", "akamaitechnologies.com"}
_DOC_IP_PREFIXES = ("192.0.2.", "198.51.100.", "203.0.113.", "224.0.0.", "239.255.255.")
_DOC_HOSTNAMES = {"splunk-sh-01", "smarthost-01"}
_DOC_DOMAIN_USER_PREFIXES = ("test\\", "corp2\\")
_DOC_DOMAIN_USER_EXACT = {
    "authority\\system",
    "authority\\\\system",
    "protection\\datacollection",
    "protection\\\\datacollection",
}


def _iter_strings(payload: Any):
    if isinstance(payload, str):
        yield payload
    elif isinstance(payload, list):
        for item in payload:
            yield from _iter_strings(item)
    elif isinstance(payload, dict):
        for value in payload.values():
            yield from _iter_strings(value)


def scan_redacted_text(text: str) -> list[tuple[str, str]]:
    """Return list of (finding_kind, snippet) for any suspicious unredacted pattern."""
    findings: list[tuple[str, str]] = []
    checks = [
        ("PEM", PEM_RE),
        ("SECRET", SECRET_ASSIGN_RE),
        ("BEARER", BEARER_RE),
        ("EMAIL", EMAIL_RE),
        ("IPV4", IPV4_RE),
        ("FQDN", FQDN_RE),
        ("HOSTNAME", HOSTNAME_RE),
        ("DOMAIN_USER", DOMAIN_USER_RE),
        ("WIN_PROFILE", WINDOWS_PROFILE_RE),
        ("EDIPI", EDIPI_RE),
    ]
    for kind, pattern in checks:
        for match in pattern.finditer(text):
            val = match.group(0)
            if val.startswith("[") and val.endswith("]"):
                continue
            if kind == "SECRET" and re.fullmatch(
                r"(?i)(?:password|passwd|pwd|secret|token|api[_-]?key|authorization|cookie|bearer)\s*[:=]\s*\[[A-Z]+_\d+\]",
                val.strip(),
            ):
                continue
            if kind == "IPV4" and val.startswith(_DOC_IP_PREFIXES):
                continue
            if kind == "FQDN" and (val.lower().endswith(".example.invalid") or val.lower() in _DOC_DOMAINS):
                continue
            if kind == "HOSTNAME" and val.lower() in _DOC_HOSTNAMES:
                continue
            if kind == "DOMAIN_USER" and (
                val.lower().startswith(_DOC_DOMAIN_USER_PREFIXES)
                or val.lower() in _DOC_DOMAIN_USER_EXACT
                or re.search(r"\\[nrt](?=[A-Za-z])", val)
            ):
                continue
            findings.append((kind, val[:80]))

    for match in UNIX_HOME_RE.finditer(text):
        if _is_redactable_user(match.group(2)):
            findings.append(("UNIX_HOME_USER", match.group(0)[:80]))

    for match in LOG_USER_ASSIGN_RE.finditer(text):
        if _is_redactable_user(match.group(2)):
            findings.append(("LOG_USER", match.group(0)[:80]))

    for match in LOG_USER_PHRASE_RE.finditer(text):
        if _is_redactable_user(match.group(3)):
            findings.append(("LOG_USER_PHRASE", match.group(0)[:80]))

    for match in LOG_HOST_ASSIGN_RE.finditer(text):
        findings.append(("LOG_HOST", match.group(0)[:80]))

    for match in SYSLOG_HOST_RE.finditer(text):
        findings.append(("SYSLOG_HOST", match.group(1)[:80]))

    return findings


def _collect_local_sensitive_values(payload: Any, out: set[tuple[str, str]]) -> None:
    if isinstance(payload, list):
        for item in payload:
            _collect_local_sensitive_values(item, out)
        return
    if not isinstance(payload, dict):
        return
    for key, value in payload.items():
        kind = _field_kind(str(key))
        if kind and isinstance(value, str) and value.strip():
            raw = value.strip()
            if raw.lower() in {"n/a", "none", "null", "unknown", "-", "localhost"}:
                continue
            if kind == "USER" and (raw.isdigit() or not _is_redactable_user(raw)):
                continue
            if len(raw) >= 3 and not (raw.startswith("[") and raw.endswith("]")):
                out.add((kind, raw))
                if kind == "HOST" and "." in raw:
                    short = raw.split(".", 1)[0].strip()
                    if len(short) >= 3 and not short.isdigit():
                        out.add(("HOST", short))
        else:
            _collect_local_sensitive_values(value, out)


def _locate_leak_context(
    turns: list[dict[str, Any]],
    raw: str,
    *,
    kind: str,
    max_hits: int = 3,
) -> list[str]:
    """Return safe, value-masked locations (turn, side, path, context) for a leaked value."""
    if kind in {"USER", "HOST", "EMAIL"}:
        pat = re.compile(rf"(?<![A-Za-z0-9]){re.escape(raw)}(?![A-Za-z0-9])", re.IGNORECASE)
    else:
        pat = re.compile(re.escape(raw))
    hits: list[str] = []

    def _walk(obj: Any, path: str, label: str) -> None:
        if len(hits) >= max_hits:
            return
        if isinstance(obj, dict):
            for k, v in obj.items():
                _walk(v, f"{path}.{k}" if path else str(k), label)
        elif isinstance(obj, list):
            for i, v in enumerate(obj):
                _walk(v, f"{path}[{i}]", label)
        elif isinstance(obj, str) and pat.search(obj):
            m = pat.search(obj)
            if m:
                ctx = obj[max(0, m.start() - 18) : m.end() + 18].replace("\n", " ")
                masked = pat.sub("<VALUE>", ctx)
                hits.append(f"{label} {path or '<text>'} => {masked!r}")

    for turn in turns:
        if len(hits) >= max_hits:
            break
        tnum = turn.get("turn")
        req = (turn.get("redacted_request") or {}).get("user", "")
        if isinstance(req, str) and pat.search(req):
            matched_line = False
            for line in req.splitlines():
                if line.startswith(("Investigation:", "Evidence timeline:")):
                    section, body = line.split(":", 1)
                    try:
                        parsed = json.loads(body.strip())
                    except json.JSONDecodeError:
                        continue
                    before = len(hits)
                    _walk(parsed, "", f"turn={tnum} request({section})")
                    if len(hits) > before:
                        matched_line = True
            if not matched_line:
                _walk(req, "user_prompt", f"turn={tnum} request")
        resp = turn.get("redacted_response")
        if resp is not None:
            _walk(resp, "", f"turn={tnum} response")
    return hits


def _safe_pattern_snippet(kind: str, val: str) -> str:
    """Mask the matched sensitive value while keeping the surrounding syntax visible."""
    if kind in {"HOSTNAME", "FQDN", "IPV4", "EDIPI", "EMAIL", "BEARER", "PEM"}:
        return f"<VALUE len={len(val)}>"
    if kind == "DOMAIN_USER" and "\\" in val:
        return "<DOMAIN>\\<VALUE>"
    if kind == "SECRET":
        m = re.match(r"(?i)^([A-Za-z_-]+\s*[:=]\s*)(.+)$", val)
        if m:
            return f"{m.group(1)}<VALUE>"
        return f"<VALUE len={len(val)}>"
    if kind == "LOG_USER_PHRASE":
        return re.sub(
            r"""(\s+)(["']?)([A-Za-z][A-Za-z0-9._-]{2,63})\2(?=["'\s,;()]|$)$""",
            r"\1\2<VALUE>\2",
            val,
        )
    if kind in {"LOG_USER", "LOG_HOST"}:
        m = re.match(r"""^([A-Za-z_]+\s*=\s*"?)([^"]+)("?)$""", val)
        if m:
            return f"{m.group(1)}<VALUE>{m.group(3)}"
    return f"<VALUE len={len(val)}>"


def audit_file(audit_path: Path) -> list[str]:
    """Audit one .gemini_redacted_audit.json file and cross-check its local report."""
    errors: list[str] = []
    data = json.loads(audit_path.read_text(encoding="utf-8"))
    turns = data.get("wire_turns") or []
    all_text = "\n".join(_iter_strings(turns))

    for kind, snippet in scan_redacted_text(all_text):
        safe_snippet = _safe_pattern_snippet(kind, snippet)
        errors.append(f"{audit_path.name}: pattern {kind} matched {safe_snippet!r}")

    local_report_path = audit_path.with_name(
        audit_path.name.replace(".gemini_redacted_audit.json", ".json")
    )
    if local_report_path.is_file():
        local_data = json.loads(local_report_path.read_text(encoding="utf-8"))
        sensitive: set[tuple[str, str]] = set()
        _collect_local_sensitive_values(local_data, sensitive)
        for kind, raw in sorted(sensitive):
            if kind in {"USER", "HOST", "EMAIL"}:
                hit = re.search(rf"(?<![A-Za-z0-9]){re.escape(raw)}(?![A-Za-z0-9])", all_text, re.IGNORECASE)
            else:
                hit = raw in all_text
            if hit:
                locations = _locate_leak_context(turns, raw, kind=kind)
                if locations:
                    detail = "; ".join(locations)
                    errors.append(
                        f"{audit_path.name}: local {kind} value leaked ({detail})"
                    )
                else:
                    errors.append(f"{audit_path.name}: local {kind} value appeared in wire_turns")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Offline check for unredacted identifiers in Gemini wire audit files.")
    parser.add_argument("files", nargs="*", help="Specific .gemini_redacted_audit.json files (default: reports/*.gemini_redacted_audit.json).")
    args = parser.parse_args()

    if args.files:
        targets = [Path(p) for p in args.files]
    else:
        reports_dir = HERE.parent / "reports"
        targets = sorted(reports_dir.rglob("*.gemini_redacted_audit.json")) if reports_dir.is_dir() else []

    if not targets:
        print("No .gemini_redacted_audit.json files found in reports/. Run an investigation first or pass a file path.")
        return 0

    all_errors: list[str] = []
    for path in targets:
        if not path.is_file():
            all_errors.append(f"Missing file: {path}")
            continue
        errs = audit_file(path)
        if errs:
            all_errors.extend(errs)
        else:
            print(f"PASS: {path.name} (0 leaks)")

    if all_errors:
        print("\nFAILURES DETECTED:")
        for err in all_errors:
            print(f"  - {err}")
        return 1
    print(f"\nALL CLEAN: {len(targets)} audit file(s) verified with 0 leaks.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

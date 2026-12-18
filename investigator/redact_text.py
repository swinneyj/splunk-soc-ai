#!/usr/bin/env python3
"""Offline text/JSON redactor for safely sharing logs, reports, or console output.

Usage:
    python investigator/redact_text.py --clipboard
    python investigator/redact_text.py --file path/to/log.txt
    echo "user=alice host=SRV-01.corp.example.com" | python investigator/redact_text.py
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from check_redaction_audit import scan_redacted_text  # noqa: E402
from llm.redaction import redact_payload, summarize_redaction  # noqa: E402
from llm.token_vault import TokenVault  # noqa: E402


def redact_text_payload(text: str) -> dict[str, Any]:
    """Redact plain text or JSON text via TokenVault and run the offline leak scan."""
    raw = str(text or "")
    if not raw.strip():
        return {
            "redacted_text": "",
            "token_count": 0,
            "kinds": {},
            "audit_findings": [],
        }
    vault = TokenVault("manual-redact")
    stripped = raw.lstrip()
    parsed: Any = None
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            parsed = None

    if parsed is not None:
        redacted_obj = redact_payload(redact_payload(parsed, vault), vault)
        redacted_text = json.dumps(redacted_obj, indent=2, ensure_ascii=False, default=str)
    else:
        redacted_text = str(redact_payload(redact_payload(raw, vault), vault))

    summary = summarize_redaction(vault)
    findings = scan_redacted_text(redacted_text)
    return {
        "redacted_text": redacted_text,
        "token_count": summary.token_count,
        "kinds": summary.kinds,
        "audit_findings": [{"kind": k, "snippet": s} for k, s in findings],
    }


def _read_clipboard() -> str:
    if os.name == "nt":
        proc = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "Get-Clipboard -Raw"],
            capture_output=True, text=True, encoding="utf-8", errors="replace", check=False,
        )
        return proc.stdout or ""
    if sys.platform == "darwin":
        proc = subprocess.run(["pbpaste"], capture_output=True, text=True, encoding="utf-8", errors="replace", check=False)
        return proc.stdout or ""
    raise RuntimeError("Clipboard mode is supported on Windows and macOS; pass --file or stdin.")


def _write_clipboard(text: str) -> bool:
    if os.name == "nt":
        proc = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "$input | Set-Clipboard"],
            input=text, text=True, encoding="utf-8", errors="replace", check=False,
        )
        return proc.returncode == 0
    if sys.platform == "darwin":
        proc = subprocess.run(["pbcopy"], input=text, text=True, encoding="utf-8", errors="replace", check=False)
        return proc.returncode == 0
    return False


def main() -> int:
    parser = argparse.ArgumentParser(description="Redact sensitive identifiers from pasted/clipboard text.")
    parser.add_argument("--file", help="Input file path to redact.")
    parser.add_argument("--clipboard", action="store_true", help="Read from clipboard and copy redacted output back.")
    parser.add_argument("--copy", action="store_true", help="Copy redacted output back to clipboard.")
    args = parser.parse_args()

    if args.file:
        raw = Path(args.file).read_text(encoding="utf-8", errors="replace")
    elif args.clipboard:
        raw = _read_clipboard()
    else:
        raw = sys.stdin.read()

    if not raw.strip():
        print("No input text found to redact.", file=sys.stderr)
        return 1

    result = redact_text_payload(raw)
    copied = False
    if args.clipboard or args.copy:
        copied = _write_clipboard(result["redacted_text"])

    kinds_str = ", ".join(f"{k}={v}" for k, v in sorted(result["kinds"].items())) or "none"
    findings = result["audit_findings"]
    print(f"[redact] Tokens masked: {result['token_count']} ({kinds_str})", file=sys.stderr)
    print(
        f"[redact] Audit check: {'PASS (0 leaks)' if not findings else f'WARN ({len(findings)} pattern match(es))'}",
        file=sys.stderr,
    )
    if copied:
        print("[redact] Redacted text copied to clipboard.", file=sys.stderr)
    print(result["redacted_text"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

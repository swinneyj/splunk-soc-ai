"""Standalone helper module for autonomous_investigator.py.

Centralizes policy loading, prompt rendering, entity normalization,
safe drilldown token substitution, SPL safety validation, and ES enum checks.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


ISO_INLINE_TIME_RE = re.compile(
    r"""\b(?:earliest|latest)\s*=\s*"?\d{4}-\d{2}-\d{2}T[^"\s]+"?""",
    re.IGNORECASE,
)
TOKEN_RE = re.compile(r"\$([A-Za-z0-9_\.]+)\$")
INDEX_RE = re.compile(r"""\bindex\s*=\s*"?([^"\s|\)]+)"?""", re.IGNORECASE)
INPUTLOOKUP_RE = re.compile(
    r"""\|\s*inputlookup\b[^|]*?\b([A-Za-z0-9_.-]+\.csv)\b""",
    re.IGNORECASE,
)


def load_policy(policy_path: str | Path = "policy.json") -> Dict[str, Any]:
    """Load the global read-only safety policy from JSON."""
    return json.loads(Path(policy_path).read_text(encoding="utf-8"))


def render_system_prompt(
    prompt_path: str | Path,
    env_context_path: str | Path,
    policy: Dict[str, Any],
    rule_metadata: Dict[str, Any] | str,
    advisory_sop: str = "",
) -> str:
    """Render gateway_system_prompt.txt with environment, rule, and policy context."""
    template = Path(prompt_path).read_text(encoding="utf-8")
    env_context = Path(env_context_path).read_text(encoding="utf-8").strip()

    if isinstance(rule_metadata, dict):
        rule_meta_str = json.dumps(rule_metadata, indent=2, default=str)
    else:
        rule_meta_str = str(rule_metadata).strip()

    sop_text = advisory_sop.strip() if advisory_sop else "None available for this rule."
    allowed_indexes = ", ".join(policy.get("allowed_indexes", []))
    allowed_lookups = ", ".join(policy.get("allowed_lookups", []))

    replacements = {
        "{{ENVIRONMENT_CONTEXT}}": env_context,
        "{{RULE_METADATA}}": rule_meta_str,
        "{{ADVISORY_SOP}}": sop_text,
        "{{ALLOWED_INDEXES}}": allowed_indexes,
        "{{ALLOWED_LOOKUPS}}": allowed_lookups,
    }
    rendered = template
    for placeholder, value in replacements.items():
        rendered = rendered.replace(placeholder, value)
    return rendered


def normalize_entities(notable: Dict[str, Any]) -> Dict[str, str]:
    """Extract normalized host_short and user_short from any Splunk Cloud ES notable."""
    raw_host = ""
    for field in ("src_host", "orig_host", "dest", "dest_host", "src"):
        val = str(notable.get(field) or "").strip()
        if val and val.lower() not in ("unknown", "none", "-"):
            raw_host = val
            break

    # Strip FQDN suffix unless the value is an IPv4 address
    if raw_host and not re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", raw_host):
        host_short = raw_host.split(".")[0]
    else:
        host_short = raw_host

    raw_user = str(notable.get("user") or notable.get("User") or notable.get("user_name") or "").strip()
    user_short = ""
    if raw_user:
        lines = [ln.strip().strip("'\"") for ln in raw_user.splitlines() if ln.strip()]
        non_sid = [ln for ln in lines if not re.match(r"^S-1-5-", ln, re.IGNORECASE)]
        chosen = non_sid[-1] if non_sid else lines[-1]
        # Strip Windows DOMAIN\ prefix
        user_short = chosen.split("\\")[-1].strip()

    return {
        "host_raw": raw_host,
        "host_short": host_short,
        "user_raw": raw_user,
        "user_short": user_short,
    }


def validate_spl(spl: str, policy: Dict[str, Any]) -> Tuple[bool, str, List[str]]:
    """Validate an autonomous SPL query against policy.json.

    Returns:
        (is_valid, cleaned_spl, errors)
    """
    errors: List[str] = []
    cleaned = spl.strip()

    # 1. Strip inline ISO-8601 earliest/latest so REST form params control time bounds
    if policy.get("execution_limits", {}).get("forbid_inline_iso_time_bounds", True):
        cleaned = ISO_INLINE_TIME_RE.sub("", cleaned)
        cleaned = re.sub(r"\s{2,}", " ", cleaned).strip()

    # 2. Hard-block wildcard index patterns
    for pattern in policy.get("blocked_spl_patterns", ["index=*"]):
        if pattern.lower() in cleaned.lower():
            errors.append(f"Blocked SPL pattern detected: {pattern}")

    # 3. Hard-block write / side-effect commands
    for cmd in policy.get("blocked_spl_commands", []):
        if re.search(rf"(?:^|\|)\s*{re.escape(cmd)}\b", cleaned, re.IGNORECASE):
            errors.append(f"Blocked write/side-effect SPL command: {cmd}")

    # 4. Permit only the explicitly allowlisted REST metadata endpoint.
    rest_endpoints = re.findall(r"\|\s*rest\s+(?:splunk_server=\w+\s+)?([^\s|]+)", cleaned, re.IGNORECASE)
    allowed_rest_endpoints = {endpoint.lower() for endpoint in policy.get("allowed_rest_endpoints", [])}
    if rest_endpoints:
        for endpoint in rest_endpoints:
            if endpoint.lower() not in allowed_rest_endpoints:
                errors.append(f"Unapproved REST endpoint: {endpoint}")
        return (len(errors) == 0, cleaned, errors)

    # 5. Enforce approved index or approved inputlookup
    allowed_indexes = {idx.lower() for idx in policy.get("allowed_indexes", [])}
    allowed_lookups = {lk.lower() for lk in policy.get("allowed_lookups", [])}

    found_indexes = [m.lower() for m in INDEX_RE.findall(cleaned)]
    found_lookups = [m.lower() for m in INPUTLOOKUP_RE.findall(cleaned)]

    if found_indexes:
        if allowed_indexes:
            for idx in found_indexes:
                if idx not in allowed_indexes:
                    errors.append(f"Unapproved index: {idx}")
    elif found_lookups:
        for lk in found_lookups:
            if lk not in allowed_lookups:
                errors.append(f"Unapproved lookup: {lk}")
    else:
        errors.append("Query must explicitly specify an approved index or approved inputlookup.")

    return (len(errors) == 0, cleaned, errors)


def render_safe_drilldown(
    drilldown_spl: str,
    notable: Dict[str, Any],
    policy: Dict[str, Any],
) -> Tuple[Optional[str], List[str]]:
    """Substitute $token$ placeholders in a rule's drilldown_search and validate it.

    Returns:
        (safe_spl_or_None, errors)
    """
    if not drilldown_spl or not drilldown_spl.strip():
        return None, ["No drilldown_search defined."]

    def _replace(match: re.Match[str]) -> str:
        key = match.group(1)
        aliases = {"name": "search_name", "rule_name": "search_name"}
        val = notable.get(key)
        if val is None:
            val = notable.get(aliases.get(key, ""))
        if val is None or str(val).strip() == "":
            return match.group(0)
        return str(val).strip().replace("\\", "\\\\")

    rendered = TOKEN_RE.sub(_replace, drilldown_spl)
    unresolved = TOKEN_RE.findall(rendered)
    if unresolved:
        return None, [f"Unresolved drilldown token(s): {', '.join(sorted(set(unresolved)))}"]

    is_valid, cleaned, errors = validate_spl(rendered, policy)
    if not is_valid:
        return None, errors
    return cleaned, []


def validate_conclusion(payload: Dict[str, Any], policy: Dict[str, Any]) -> Tuple[bool, List[str]]:
    """Verify Gateway's final conclusion payload conforms to strict Splunk Cloud ES enums."""
    errors: List[str] = []
    enums = policy.get("output_enums", {})

    for field in ("verdict", "recommended_status", "recommended_disposition"):
        allowed = enums.get(field, [])
        val = payload.get(field)
        if allowed and val not in allowed:
            errors.append(f"Invalid {field}: {val!r} (expected one of {allowed})")

    if payload.get("verdict") == "Benign Positive" and policy.get("guardrails", {}).get(
        "require_raw_trigger_for_benign_verdict", True
    ):
        if not payload.get("evidence_summary"):
            errors.append("Benign Positive verdict requires non-empty evidence_summary.")

    return (len(errors) == 0, errors)

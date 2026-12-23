"""Redact identifiers and secrets before any Gemini request."""
from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field
from typing import Any

from .token_vault import TokenVault

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
IPV6_RE = re.compile(r"\b(?:[A-Fa-f0-9]{1,4}:){2,7}[A-Fa-f0-9]{1,4}\b")
MAC_RE = re.compile(r"\b(?:[0-9A-Fa-f]{2}([-:])){5}[0-9A-Fa-f]{2}\b")
COMPACT_MAC_RE = re.compile(r"\b(?=[0-9A-Fa-f]*[A-Fa-f])(?=[0-9A-Fa-f]*\d)[0-9A-Fa-f]{12}\b")
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")
API_KEY_PREFIX_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{30,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})\b"
)
EDIPI_RE = re.compile(r"\b\d{10}\b")
FQDN_RE = re.compile(
    r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+(?:example\.invalid|local|internal|corp|lan|com|net|org|gov|mil|edu|us|io)\b",
    re.IGNORECASE,
)
HOSTNAME_RE = re.compile(
    r"(?<![A-Za-z0-9-])(?:(?:WKS|NDC|Lab|HOST|SRV|WKSTN|LAPTOP|DESKTOP|VM)-[A-Za-z0-9-]+|"
    r"(?!(?:utf|sha|tls|ssl|http|https|x86|win|rhel|ios|arm|amd|cve|iso|aes\d*|des|rsa|ecdsa|gemini|gpt|claude|ta\d+)-)"
    r"(?=[A-Za-z0-9-]*\d)[A-Za-z][A-Za-z0-9]{1,15}-[A-Za-z0-9]{2,16}(?:-[A-Za-z0-9]{1,12})?)(?![A-Za-z0-9-])",
    re.IGNORECASE,
)
# Negative lookbehind so C:\Users\<ANALYST_USERNAME> is not treated as DOMAIN\user.
DOMAIN_USER_RE = re.compile(
    r"(?<![\\:])\b[A-Za-z][A-Za-z0-9._-]{1,32}\\{1,2}[A-Za-z][A-Za-z0-9._-]{1,64}\b"
)
UPN_USER_RE = re.compile(r"\b[A-Za-z][A-Za-z0-9._-]{1,64}@[A-Za-z0-9.-]+\b")
UNIX_HOME_RE = re.compile(
    r"(?i)(/home/(?:ldap/)?|/Users/)([A-Za-z][A-Za-z0-9._-]{1,63})(?=/|$|[^A-Za-z0-9._-])"
)
LOG_USER_ASSIGN_RE = re.compile(
    r'(?i)\b(acct|user|username|src_user|dest_user|target_user|ruser|luser|suser|duser)\s*=\s*"?([A-Za-z][A-Za-z0-9._-]{1,63})"?'
)
LOG_USER_PHRASE_RE = re.compile(
    r"""(?i)\b(for(?:\s+invalid)?\s+user|of\s+user|by\s+user|as\s+user|kinit|ipa\s+user-(?:add|mod|del)|sudo\s+-u|su\s+-|session\s+(?:opened|closed)\s+for\s+user(?:\s+\S+\s+by)?)\s+(["']?)([A-Za-z][A-Za-z0-9._-]{2,63})\2(?=["'\s,;()]|$)"""
)
USER_AUID_RE = re.compile(r"""(?i)\b(administrator|account|user)\s+([A-Za-z][A-Za-z0-9._-]{2,63})(?=\s*\(AUID\b)""")
LOG_HOST_ASSIGN_RE = re.compile(
    r'(?i)\b(host|hostname|src_host|dest_host|orig_host|dvc)\s*=\s*"?([A-Za-z0-9][A-Za-z0-9._-]{2,63})"?'
)
SYSLOG_HOST_RE = re.compile(
    r"(?:^|\n)(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+([A-Za-z0-9][A-Za-z0-9._-]{2,63})\s+[A-Za-z0-9._/-]+(?:\[\d+\])?:"
)
_GENERIC_SHORT_HOST_PREFIXES = {"www", "api", "app", "mail", "smtp", "imap", "dns", "ntp", "localhost"}
_NON_HOST_ALLOWLIST = {
    "localhost", "unknown", "none", "null", "n/a", "-",
    "info", "warn", "warning", "error", "debug", "notice",
    "local", "host", "server", "client", "splunk", "linux", "windows",
    "source", "sourcetype", "status", "action", "query", "index", "fields",
    "rows", "name", "title", "owner", "user", "users", "unix", "sshd",
    "sudo", "kernel", "audit", "auditd", "system", "service", "account",
    "accounts", "threat", "interactive", "logon", "gitlab", "github",
}


def _is_vault_token(value: str) -> bool:
    return bool(re.fullmatch(r"\[[A-Z]+_\d+\]", value.strip()))


def _is_redactable_host(value: str) -> bool:
    cleaned = value.strip()
    if len(cleaned) < 3 or _is_vault_token(cleaned):
        return False
    return cleaned.lower() not in _NON_HOST_ALLOWLIST
_SYSTEM_USER_ALLOWLIST = {
    "root", "nobody", "system", "unknown", "none", "null", "ldap",
    "nt authority\\system", "local service", "network service",
    "sys", "bin", "adm", "daemon", "lp", "sync", "shutdown", "halt",
    "mail", "operator", "games", "ftp", "sshd", "dbus", "polkitd",
    "chrony", "postfix", "rpc", "ntp", "systemd-network", "systemd-resolve",
    "tss", "cockpit-ws", "nobody4", "noaccess", "n/a", "-",
    "git", "nginx", "apache", "www-data", "postgres", "redis",
    "user", "host", "hosts", "hostname", "ip", "edipi", "email", "secret", "mac", "other",
    "false", "true", "local", "splunk", "server", "client",
    "the", "this", "that", "sourcetype", "index", "default", "search", "query", "rule", "alert",
}


def _is_redactable_user(value: str) -> bool:
    cleaned = value.strip()
    if len(cleaned) < 3 or _is_vault_token(cleaned):
        return False
    return cleaned.lower() not in _SYSTEM_USER_ALLOWLIST
SECRET_ASSIGN_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|authorization|cookie|bearer)\s*[:=]\s*([^\s,;]+)"
)
BEARER_RE = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-+=/]{8,}")
PEM_RE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.DOTALL)
# Matches C:\Users\<ANALYST_USERNAME> and JSON-escaped C:\Users\<ANALYST_USERNAME> including
# 8.3 short names such as ANALYS~1.TST. Do not intern later path segments
# (Users, AppData, Temp) as USER tokens.
WINDOWS_PROFILE_RE = re.compile(r"(?i)C:\\+Users\\+([A-Za-z0-9._~-]+)")
JSON_USER_FIELD_RE = re.compile(
    r'(?i)"(?:user|username|src_user|dest_user|accountname|owner|alert_user)"\s*:\s*"([^"]{1,64})"'
)

SENSITIVE_FIELD_NAMES = {
    "user", "src_user", "dest_user", "username", "accountname", "targetusername",
    "subjectusername", "userid", "src_user_id", "owner", "alert_user",
    "host", "hostname", "src_host", "dest_host", "orig_host", "dvc", "computer",
    "src", "dest", "src_ip", "dest_ip", "destinationip", "destinationips",
    "alert_destination", "clientip", "ip", "c_ip",
    "edipi", "test-org_id", "test-orgid", "cac_edipi",
    "email", "mail", "user_email",
    "mac", "src_mac", "dest_mac",
    "password", "passwd", "secret", "token", "api_key", "apikey", "authorization",
    "cookie", "session_id",
}

SKIP_REDACT_KEYS = {"spl", "earliest", "latest", "playbook_id", "question_answered", "rationale"}


@dataclass
class RedactionResult:
    payload: Any
    token_count: int
    kinds: dict[str, int] = field(default_factory=dict)


def _intern_host_and_short(value: str, vault: TokenVault) -> str:
    cleaned = value.strip()
    if not _is_redactable_host(cleaned):
        return cleaned
    token = vault.intern("HOST", cleaned)
    if "." in cleaned:
        short = cleaned.split(".", 1)[0].strip()
        looks_like_host = any(ch.isdigit() for ch in short) or "-" in short or len(short) >= 6
        if (
            len(short) >= 4
            and looks_like_host
            and _is_redactable_host(short)
            and short.lower() not in _GENERIC_SHORT_HOST_PREFIXES
            and not short.isdigit()
        ):
            vault.intern("HOST", short)
    return token


_NON_SECRET_VALUES = {"none", "null", "(null)", "n/a", "true", "false", "unknown", "empty", "redacted", "-", "0", "1"}


def _is_redactable_secret(value: str) -> bool:
    cleaned = value.strip().strip("\"'")
    if len(cleaned) < 4 or _is_vault_token(cleaned):
        return False
    return cleaned.lower() not in _NON_SECRET_VALUES


def redact_text(text: str, vault: TokenVault) -> str:
    if not text:
        return text
    redacted = text
    redacted = PEM_RE.sub(lambda m: vault.intern("SECRET", m.group(0)), redacted)
    redacted = JWT_RE.sub(lambda m: vault.intern("SECRET", m.group(0)), redacted)
    redacted = API_KEY_PREFIX_RE.sub(lambda m: vault.intern("SECRET", m.group(0)), redacted)

    def _secret_assign(match: re.Match[str]) -> str:
        raw_val = match.group(2)
        if not _is_redactable_secret(raw_val):
            return match.group(0)
        cleaned_val = raw_val.strip("\"' ")
        return f"{match.group(1)}={vault.intern('SECRET', cleaned_val)}"

    redacted = SECRET_ASSIGN_RE.sub(_secret_assign, redacted)
    redacted = BEARER_RE.sub(lambda m: vault.intern("SECRET", m.group(0)), redacted)

    def _win_profile(match: re.Match[str]) -> str:
        return match.group(0).replace(match.group(1), vault.intern("USER", match.group(1)))

    redacted = WINDOWS_PROFILE_RE.sub(_win_profile, redacted)

    def _json_user(match: re.Match[str]) -> str:
        return match.group(0).replace(match.group(1), vault.intern("USER", match.group(1)))

    redacted = JSON_USER_FIELD_RE.sub(_json_user, redacted)
    redacted = EMAIL_RE.sub(lambda m: vault.intern("EMAIL", m.group(0)), redacted)
    redacted = DOMAIN_USER_RE.sub(lambda m: vault.intern("USER", m.group(0)), redacted)
    redacted = UPN_USER_RE.sub(lambda m: vault.intern("USER", m.group(0)), redacted)

    def _unix_home(match: re.Match[str]) -> str:
        user_part = match.group(2)
        if not _is_redactable_user(user_part):
            return match.group(0)
        return match.group(1) + vault.intern("USER", user_part)

    redacted = UNIX_HOME_RE.sub(_unix_home, redacted)

    def _log_user_assign(match: re.Match[str]) -> str:
        user_part = match.group(2)
        if not _is_redactable_user(user_part):
            return match.group(0)
        return match.group(0).replace(user_part, vault.intern("USER", user_part))

    redacted = LOG_USER_ASSIGN_RE.sub(_log_user_assign, redacted)

    def _log_user_phrase(match: re.Match[str]) -> str:
        prefix = match.group(1)
        quote = match.group(2)
        user_part = match.group(3)
        # In "session opened/closed for user <u1> by <u2>", redact <u1> as well.
        sess_m = re.match(
            r"""(?i)^(session\s+(?:opened|closed)\s+for\s+user\s+)(\S+)(\s+by)$""",
            prefix,
        )
        if sess_m:
            u1 = sess_m.group(2).strip("\"'")
            if _is_redactable_user(u1):
                prefix = f"{sess_m.group(1)}{vault.intern('USER', u1)}{sess_m.group(3)}"
        if not _is_redactable_user(user_part):
            return f"{prefix} {quote}{user_part}{quote}"
        return f"{prefix} {quote}{vault.intern('USER', user_part)}{quote}"

    redacted = LOG_USER_PHRASE_RE.sub(_log_user_phrase, redacted)

    def _user_auid(match: re.Match[str]) -> str:
        user_part = match.group(2)
        if not _is_redactable_user(user_part):
            return match.group(0)
        return f"{match.group(1)} {vault.intern('USER', user_part)}"

    redacted = USER_AUID_RE.sub(_user_auid, redacted)

    def _ip(match: re.Match[str]) -> str:
        value = match.group(0)
        try:
            ipaddress.ip_address(value)
        except ValueError:
            return value
        return vault.intern("IP", value)

    redacted = IPV4_RE.sub(_ip, redacted)
    redacted = IPV6_RE.sub(_ip, redacted)
    redacted = MAC_RE.sub(lambda m: vault.intern("MAC", m.group(0)), redacted)
    redacted = COMPACT_MAC_RE.sub(lambda m: vault.intern("MAC", m.group(0)), redacted)
    redacted = FQDN_RE.sub(lambda m: _intern_host_and_short(m.group(0), vault), redacted)
    redacted = HOSTNAME_RE.sub(lambda m: vault.intern("HOST", m.group(0)), redacted)
    redacted = LOG_HOST_ASSIGN_RE.sub(lambda m: m.group(0).replace(m.group(2), _intern_host_and_short(m.group(2), vault)), redacted)
    redacted = SYSLOG_HOST_RE.sub(lambda m: m.group(0).replace(m.group(1), _intern_host_and_short(m.group(1), vault), 1), redacted)
    redacted = EDIPI_RE.sub(lambda m: vault.intern("EDIPI", m.group(0)), redacted)
    return vault.mask(redacted)


def _field_kind(name: str) -> str | None:
    lowered = re.sub(r"[^a-z0-9]", "", name.lower())
    if lowered in {"user", "srcuser", "destuser", "username", "accountname", "targetusername",
                   "subjectusername", "userid", "srcuserid", "owner", "alertuser",
                   "ruser", "luser", "suser", "duser", "acct", "funcpoc", "techpoc", "govpoc"}:
        return "USER"
    if lowered in {
        "host", "hostname", "hostshort", "srchost", "srchostshort",
        "desthost", "desthostshort", "orighost", "orighostshort",
        "dvc", "computer", "computername", "devicename", "affectedhost",
        "domainname", "fqdn", "srcdns", "destdns",
    }:
        return "HOST"
    if lowered in {"src", "dest", "srcip", "destip", "destinationip", "destinationips",
                   "alertdestination", "clientip", "ip", "cip", "privateipaddress"}:
        return "IP"
    if lowered in {"edipi", "testorgid", "cacedipi"}:
        return "EDIPI"
    if lowered in {"email", "mail", "useremail"}:
        return "EMAIL"
    if lowered in {"mac", "srcmac", "destmac"}:
        return "MAC"
    if lowered in {"password", "passwd", "secret", "token", "apikey", "authorization", "cookie", "sessionid"}:
        return "SECRET"
    return None


def _preintern_structured_fields(payload: Any, vault: TokenVault) -> None:
    """Intern structured sensitive fields first so later/earlier raw text always masks them."""
    if isinstance(payload, list):
        for item in payload:
            _preintern_structured_fields(item, vault)
        return
    if not isinstance(payload, dict):
        return
    for key, value in payload.items():
        kind = _field_kind(str(key))
        if kind and isinstance(value, str) and value.strip() and not _is_vault_token(value):
            raw = value.strip()
            if kind == "IP":
                try:
                    ipaddress.ip_address(raw)
                    vault.intern("IP", raw)
                except ValueError:
                    _intern_host_and_short(raw, vault)
            elif kind == "HOST":
                _intern_host_and_short(raw, vault)
            else:
                if kind == "USER" and not _is_redactable_user(raw):
                    continue
                vault.intern(kind, raw)
        else:
            _preintern_structured_fields(value, vault)


def redact_payload(payload: Any, vault: TokenVault, *, path: str = "", _preinterned: bool = False) -> Any:
    """Recursively redact a JSON-able payload using the investigation vault."""
    if not _preinterned:
        _preintern_structured_fields(payload, vault)
    if payload is None or isinstance(payload, (int, float, bool)):
        return payload
    if isinstance(payload, str):
        return redact_text(payload, vault)
    if isinstance(payload, list):
        return [redact_payload(item, vault, path=f"{path}[]", _preinterned=True) for item in payload]
    if isinstance(payload, dict):
        redacted: dict[str, Any] = {}
        for key, value in payload.items():
            kind = _field_kind(str(key))
            if kind and isinstance(value, str) and value.strip() and not _is_vault_token(value):
                if kind == "IP":
                    try:
                        ipaddress.ip_address(value.strip())
                        redacted[key] = vault.intern("IP", value.strip())
                        continue
                    except ValueError:
                        # Hostnames sometimes land in dest/src. Treat as host.
                        redacted[key] = _intern_host_and_short(value.strip(), vault)
                        continue
                if kind == "HOST":
                    redacted[key] = _intern_host_and_short(value.strip(), vault)
                    continue
                if kind == "USER" and not _is_redactable_user(value):
                    redacted[key] = value
                    continue
                redacted[key] = vault.intern(kind, value.strip())
                continue
            redacted[key] = redact_payload(value, vault, path=f"{path}.{key}", _preinterned=True)
        return redacted
    return redact_text(str(payload), vault)


def summarize_redaction(vault: TokenVault) -> RedactionResult:
    kinds: dict[str, int] = {}
    for token, kind in vault.mapping_for_audit().items():
        kinds[kind] = kinds.get(kind, 0) + 1
    return RedactionResult(payload=None, token_count=len(vault.tokens()), kinds=kinds)


def scan_unredacted_patterns(text: str) -> list[str]:
    """Independent outbound leak detector returning only leaked kind names.

    Catches raw emails, valid IPs, MACs, private keys, JWTs, API keys,
    bearer tokens, secret assignments, and unredacted Windows profile paths
    even if they were never interned into a TokenVault.
    """
    if not text:
        return []
    leaks: list[str] = []

    def _flag(kind: str) -> None:
        if kind not in leaks:
            leaks.append(kind)

    if PEM_RE.search(text) or JWT_RE.search(text) or API_KEY_PREFIX_RE.search(text) or BEARER_RE.search(text):
        _flag("SECRET")
    for match in SECRET_ASSIGN_RE.finditer(text):
        val = match.group(2)
        if _is_redactable_secret(val) and not _is_vault_token(val):
            _flag("SECRET")
            break
    if EMAIL_RE.search(text):
        _flag("EMAIL")
    for match in IPV4_RE.finditer(text):
        try:
            ipaddress.ip_address(match.group(0))
            _flag("IP")
            break
        except ValueError:
            continue
    if MAC_RE.search(text) or COMPACT_MAC_RE.search(text):
        _flag("MAC")
    for match in WINDOWS_PROFILE_RE.finditer(text):
        if not _is_vault_token(match.group(1)):
            _flag("USER")
            break
    return leaks


def dumps_redacted(payload: Any, vault: TokenVault) -> str:
    return json.dumps(redact_payload(payload, vault), default=str)

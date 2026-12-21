"""Proactive Day-0 Emergent CVE Hunt workflow.

Provides:
- Cached CISA KEV + NVD API 2.0 feed with background refresh & stale-cache fallback.
- Strict input sanitization for CVE IDs, product keywords, and URI patterns.
- Parallel 3-query read-only Splunk fan-out (Q1 confirmed, Q2 inventory pivot, Q3 exploitation).
- Deterministic exposure verdict matrix with embedded/backport detection.
- TokenVault-redacted executive report generation (raw hosts/IPs restored locally only).
"""
from __future__ import annotations

import json
import os
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from llm.gateway import build_provider
from llm.redaction import redact_payload, summarize_redaction
from llm.token_vault import TokenVault

CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
PRODUCT_KEYWORD_RE = re.compile(r"^[a-zA-Z0-9._ -]{2,40}$")
BACKPORT_RE = re.compile(
    r"(?i)(?:[-.]el\d+(?:_\d+)?|ubuntu\d*|deb\d+|amzn\d*|\.fc\d+|sles\d+|rh\d+|~deb|~ubuntu)"
)
EMBEDDED_RE = re.compile(
    r"(?i)(?:shared\.tp\.|bundled|embedded|aurora\.|sap\s*bo|oracle_home|internal\.tp|shaded)"
)
VERSION_TOKEN_RE = re.compile(r"\d+(?:\.\d+)+")

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

DEFAULT_REFRESH_INTERVAL_SECONDS = 45 * 60
DEFAULT_EMERGING_DAYS = 7
DEFAULT_MIN_CVSS = 7.0

# Overly broad vendor/platform names that would match too many hosts in plugin 20811/22869.
GENERIC_VENDOR_STOPWORDS = {
    "microsoft", "apple", "google", "oracle", "ibm", "adobe", "cisco", "linux",
    "windows", "apache", "mozilla", "vmware", "red hat", "redhat", "ubuntu",
    "debian", "canonical", "suse", "intel", "amd", "hp", "dell", "lenovo",
    "software", "server", "client", "foundation", "corporation", "inc", "ltd",
    "technologies", "systems", "products", "multiple", "various", "unknown",
}

OS_PRODUCT_HINTS = (
    "windows 10", "windows 11", "windows server", "linux kernel", "ubuntu linux",
    "red hat enterprise linux", "debian linux", "macos", "ios ", "ipados", "android os",
    "esxi", "freebsd", "solaris", "aix", "windows os",
)


def validate_cve_id(cve_id: str) -> str:
    """Validate and normalize a CVE ID (accepts CVE-YYYY-NNNNN, YYYY-NNNNN, or trailing NNNNN)."""
    cleaned = str(cve_id or "").strip().upper()
    if re.fullmatch(r"\d{4}-\d{4,}", cleaned):
        cleaned = f"CVE-{cleaned}"
    elif re.fullmatch(r"\d{4,}", cleaned):
        cleaned = f"CVE-{datetime.now(timezone.utc).year}-{cleaned}"
    if not CVE_ID_RE.fullmatch(cleaned):
        raise ValueError(f"Invalid CVE ID format: {cve_id!r}. Expected CVE-YYYY-NNNNN.")
    return cleaned


def validate_product_keyword(keyword: str) -> str:
    """Strictly validate a product keyword before interpolating into SPL/rex."""
    cleaned = str(keyword or "").strip()
    if not PRODUCT_KEYWORD_RE.fullmatch(cleaned):
        raise ValueError(
            "Invalid product keyword. Use 2-40 characters matching letters, digits, spaces, dots, hyphens, or underscores."
        )
    return cleaned


def sanitize_uri_pattern(pattern: str) -> str:
    """Sanitize optional URI/indicator pattern for Q3 quoted SPL matching."""
    cleaned = str(pattern or "").strip()
    if not cleaned:
        return ""
    if len(cleaned) > 120:
        raise ValueError("URI/indicator pattern must be 120 characters or fewer.")
    # Strip control characters and escape quotes/backslashes for safe SPL quoted literal.
    cleaned = re.sub(r"[\x00-\x1f\x7f]", "", cleaned)
    cleaned = cleaned.replace("\\", "\\\\").replace('"', '\\"')
    return cleaned


def _safe_float(value: Any, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _parse_version_tuple(version_str: str) -> tuple[int, ...] | None:
    match = VERSION_TOKEN_RE.search(str(version_str or ""))
    if not match:
        return None
    try:
        return tuple(int(part) for part in match.group(0).split("."))
    except ValueError:
        return None


def is_embedded_or_backported(detected_version: str, matched_software: str = "") -> bool:
    """Return True if a version/software string indicates an RPM backport or bundled wrapper."""
    combined = f"{detected_version} {matched_software}"
    if not detected_version or detected_version.strip().lower() == "unknown":
        return True
    if BACKPORT_RE.search(combined) or EMBEDDED_RE.search(combined):
        return True
    return False


def is_version_in_range(detected_version: str, version_range: str) -> bool | None:
    """Evaluate simple version expressions like '< 9.0.125', '<= 2.4.58', '>= 9.0 < 9.0.125'.

    Returns True (vulnerable), False (patched), or None (unable to determine cleanly).
    """
    ver = _parse_version_tuple(detected_version)
    expr = str(version_range or "").strip()
    if ver is None or not expr:
        return None
    clauses = re.findall(r"(<=|>=|<|>|==|=)\s*(\d+(?:\.\d+)+)", expr)
    if not clauses:
        return None
    for op, bound_raw in clauses:
        bound = _parse_version_tuple(bound_raw)
        if bound is None:
            return None
        length = max(len(ver), len(bound))
        v_pad = ver + (0,) * (length - len(ver))
        b_pad = bound + (0,) * (length - len(bound))
        if op == "<" and not (v_pad < b_pad):
            return False
        if op == "<=" and not (v_pad <= b_pad):
            return False
        if op == ">" and not (v_pad > b_pad):
            return False
        if op == ">=" and not (v_pad >= b_pad):
            return False
        if op in {"=", "=="} and not (v_pad == b_pad):
            return False
    return True


def _pick_suggested_keyword(vendor: str, product: str, cpe_products: list[str] | None = None) -> str:
    """Derive a specific, low-noise software keyword from vendor/product/CPE metadata."""
    candidates: list[str] = []
    if cpe_products:
        candidates.extend(cpe_products)
    if product:
        # Strip leading vendor name or generic vendor token so "Apache Tomcat" -> "tomcat".
        prod_tokens = [t.strip() for t in re.split(r"[\s/_-]+", product) if len(t.strip()) >= 2]
        vendor_tokens = {t.lower() for t in re.split(r"[\s/_-]+", vendor or "") if t.strip()}
        filtered = [t for t in prod_tokens if t.lower() not in vendor_tokens and t.lower() not in GENERIC_VENDOR_STOPWORDS]
        if filtered:
            candidates.append(" ".join(filtered))
            candidates.extend(reversed(filtered))
        candidates.append(product)
    for candidate in candidates:
        cleaned = re.sub(r"[^a-zA-Z0-9._ -]", " ", str(candidate)).strip().lower()
        cleaned = re.sub(r"\s+", " ", cleaned)
        if len(cleaned) < 2:
            continue
        if cleaned in GENERIC_VENDOR_STOPWORDS:
            continue
        if len(cleaned) <= 40 and PRODUCT_KEYWORD_RE.fullmatch(cleaned):
            return cleaned
    return ""


def _extract_nvd_cpe_info(cve_obj: dict[str, Any]) -> tuple[list[str], str, bool]:
    """Return (product_keywords, affected_versions_summary, is_os_cve) from NVD configurations."""
    products: list[str] = []
    versions: list[str] = []
    is_os = False
    for config in cve_obj.get("configurations") or []:
        for node in config.get("nodes") or []:
            for match in node.get("cpeMatch") or []:
                if not match.get("vulnerable", True):
                    continue
                criteria = str(match.get("criteria") or "")
                parts = criteria.split(":")
                # cpe:2.3:part:vendor:product:version:...
                if len(parts) >= 5:
                    part_type = parts[2].lower()
                    prod = parts[4].replace("_", " ").strip()
                    if part_type == "o":
                        is_os = True
                    if prod and prod != "*" and prod not in products:
                        products.append(prod)
                end_excl = match.get("versionEndExcluding")
                end_incl = match.get("versionEndIncluding")
                start_incl = match.get("versionStartIncluding")
                if end_excl:
                    clause = f">= {start_incl} < {end_excl}" if start_incl else f"< {end_excl}"
                    if clause not in versions:
                        versions.append(clause)
                elif end_incl:
                    clause = f">= {start_incl} <= {end_incl}" if start_incl else f"<= {end_incl}"
                    if clause not in versions:
                        versions.append(clause)
    return products, (versions[0] if versions else ""), is_os


def _parse_kev_entry(entry: dict[str, Any]) -> dict[str, Any] | None:
    cve_id_raw = str(entry.get("cveID") or "").strip().upper()
    if not CVE_ID_RE.fullmatch(cve_id_raw):
        return None
    vendor = str(entry.get("vendorProject") or "").strip()
    product = str(entry.get("product") or "").strip()
    short_desc = str(entry.get("shortDescription") or "").strip()
    date_added = str(entry.get("dateAdded") or "").strip()
    due_date = str(entry.get("dueDate") or "").strip()
    required_action = str(entry.get("requiredAction") or "").strip()
    vuln_name = str(entry.get("vulnerabilityName") or "").strip()
    label = f"{vendor} {product}".strip()
    summary = f"{label} — {short_desc or vuln_name}" if label else (short_desc or vuln_name)
    if len(summary) > 190:
        summary = summary[:187].rstrip() + "..."
    lower_label = label.lower()
    is_os = any(hint in lower_label for hint in OS_PRODUCT_HINTS)
    return {
        "cve_id": cve_id_raw,
        "published": date_added,
        "is_kev": True,
        "cvss_score": None,
        "impact_summary": summary,
        "suggested_keyword": _pick_suggested_keyword(vendor, product),
        "affected_versions": "",
        "is_os_cve": is_os,
        "vendor": vendor,
        "product": product,
        "due_date": due_date,
        "required_action": required_action,
        "source": "cisa_kev",
    }


_DESC_STOPWORDS = {
    "a", "an", "the", "in", "on", "of", "for", "to", "by", "via", "with", "when",
    "vulnerability", "issue", "flaw", "bug", "error", "remote", "local", "multiple",
    "attackers", "before", "through", "after", "versions", "version", "certain",
    "affected", "allows", "allow", "can", "may", "improper", "insufficient",
    "missing", "arbitrary", "unauthenticated", "authenticated", "cross", "buffer",
    "heap", "stack", "integer", "memory", "use", "out", "sql", "code", "command",
    "denial", "privilege", "escalation", "injection", "disclosure", "crafted",
    "specific", "unspecified", "discovered", "found", "prior", "earlier", "later",
}


def _extract_keyword_from_description(description: str) -> str:
    """Fallback product keyword extraction from a CVE description when CPEs are absent."""
    text = str(description or "")
    for token in re.findall(r"\b[A-Z][a-zA-Z0-9._-]{2,29}\b", text):
        low = token.lower().strip("._-")
        if len(low) < 3 or low in _DESC_STOPWORDS or low in GENERIC_VENDOR_STOPWORDS:
            continue
        if low.startswith("cve-") or low.isdigit():
            continue
        if PRODUCT_KEYWORD_RE.fullmatch(low):
            return low
    return ""


def _parse_nvd_entry(
    item: dict[str, Any],
    kev_ids: set[str],
    *,
    allow_unscored: bool = False,
) -> dict[str, Any] | None:
    cve_obj = item.get("cve") or {}
    cve_id_raw = str(cve_obj.get("id") or "").strip().upper()
    if not CVE_ID_RE.fullmatch(cve_id_raw):
        return None
    metrics = cve_obj.get("metrics") or {}
    cvss_score: float | None = None
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        metric_list = metrics.get(key) or []
        if metric_list:
            score_val = (metric_list[0].get("cvssData") or {}).get("baseScore")
            if score_val is not None:
                cvss_score = float(score_val)
                break
    if cvss_score is None:
        if not allow_unscored:
            return None
    elif cvss_score < DEFAULT_MIN_CVSS and not allow_unscored:
        return None
    descriptions = cve_obj.get("descriptions") or []
    desc = "No English description available."
    for d in descriptions:
        if d.get("lang") == "en" and d.get("value"):
            desc = str(d["value"]).strip()
            break
    cpe_products, affected_versions, is_os = _extract_nvd_cpe_info(cve_obj)
    suggested_keyword = _pick_suggested_keyword("", cpe_products[0] if cpe_products else "", cpe_products)
    if not suggested_keyword:
        suggested_keyword = _extract_keyword_from_description(desc)
    summary = desc if len(desc) <= 190 else desc[:187].rstrip() + "..."
    if cpe_products and not summary.lower().startswith(cpe_products[0].lower()):
        prefix = cpe_products[0].title()
        summary = f"{prefix} — {summary}"
        if len(summary) > 190:
            summary = summary[:187].rstrip() + "..."
    return {
        "cve_id": cve_id_raw,
        "published": str(cve_obj.get("published") or ""),
        "is_kev": cve_id_raw in kev_ids or bool(cve_obj.get("cisaExploitAdd")),
        "cvss_score": cvss_score,
        "impact_summary": summary,
        "suggested_keyword": suggested_keyword,
        "affected_versions": affected_versions,
        "is_os_cve": is_os,
        "vendor": "",
        "product": cpe_products[0] if cpe_products else "",
        "due_date": str(cve_obj.get("cisaActionDue") or ""),
        "required_action": str(cve_obj.get("cisaRequiredAction") or ""),
        "source": "nvd",
    }


def _http_get_json(url: str, headers: dict[str, str] | None = None, timeout: int = 20) -> dict[str, Any]:
    req_headers = {"User-Agent": "SplunkEvidenceInvestigator-CVEHunt/1.0", "Accept": "application/json"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


class CveFeedCache:
    """Thread-safe local JSON cache for CISA KEV and NVD API 2.0 feeds."""

    def __init__(
        self,
        cache_path: Path | None = None,
        *,
        refresh_interval_seconds: int = DEFAULT_REFRESH_INTERVAL_SECONDS,
        auto_start: bool = True,
    ) -> None:
        base_dir = Path(__file__).parent
        self.cache_path = cache_path or (base_dir / "cve_feed_cache.json")
        self.refresh_interval_seconds = max(300, int(refresh_interval_seconds))
        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._priority: list[dict[str, Any]] = []
        self._emerging: list[dict[str, Any]] = []
        self._last_refreshed: str = ""
        self._last_error: str = ""
        self._load_from_disk()
        if auto_start:
            self.start_background_refresh()

    def _load_from_disk(self) -> None:
        if not self.cache_path.exists():
            return
        try:
            data = json.loads(self.cache_path.read_text(encoding="utf-8"))
            with self._lock:
                self._priority = list(data.get("priority") or [])
                self._emerging = list(data.get("emerging") or [])
                self._last_refreshed = str(data.get("last_refreshed") or "")
                self._last_error = str(data.get("last_error") or "")
        except Exception:
            pass

    def _save_to_disk(self) -> None:
        try:
            with self._lock:
                payload = {
                    "last_refreshed": self._last_refreshed,
                    "last_error": self._last_error,
                    "priority": self._priority,
                    "emerging": self._emerging,
                }
            tmp_path = self.cache_path.with_suffix(".json.tmp")
            tmp_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
            tmp_path.replace(self.cache_path)
        except Exception:
            pass

    def refresh(self) -> dict[str, Any]:
        """Fetch latest CISA KEV and NVD API 2.0 entries; keep stale data on failure."""
        errors: list[str] = []
        new_priority: list[dict[str, Any]] | None = None
        new_emerging: list[dict[str, Any]] | None = None
        kev_ids: set[str] = set()

        # 1. CISA KEV
        try:
            kev_data = _http_get_json(CISA_KEV_URL, timeout=20)
            parsed_kev: list[dict[str, Any]] = []
            for entry in kev_data.get("vulnerabilities") or []:
                parsed = _parse_kev_entry(entry)
                if parsed:
                    parsed_kev.append(parsed)
                    kev_ids.add(parsed["cve_id"])
            parsed_kev.sort(key=lambda r: r.get("published") or "", reverse=True)
            new_priority = parsed_kev[:500]
        except Exception as exc:
            errors.append(f"CISA KEV fetch failed: {exc}")

        if not kev_ids:
            with self._lock:
                kev_ids = {r["cve_id"] for r in self._priority if r.get("cve_id")}

        # 2. NVD API 2.0 (last 7 days; paginate to reach today's newest CVEs, keep recent unscored Day-0 CVEs)
        try:
            end_dt = datetime.now(timezone.utc)
            start_dt = end_dt - timedelta(days=DEFAULT_EMERGING_DAYS)
            recent_unscored_cutoff = (end_dt - timedelta(hours=48)).strftime("%Y-%m-%dT%H:%M:%S")
            headers: dict[str, str] = {}
            nvd_key = os.environ.get("NVD_API_KEY", "").strip()
            if nvd_key:
                headers["apiKey"] = nvd_key
            raw_vulns: list[dict[str, Any]] = []
            start_index = 0
            page_size = 2000
            max_fetch = 4000
            page_delay_seconds = 1.0 if nvd_key else 6.0
            while start_index < max_fetch:
                if start_index > 0:
                    time.sleep(page_delay_seconds)
                params = urllib.parse.urlencode({
                    "pubStartDate": start_dt.strftime("%Y-%m-%dT%H:%M:%S.000"),
                    "pubEndDate": end_dt.strftime("%Y-%m-%dT%H:%M:%S.000"),
                    "resultsPerPage": str(page_size),
                    "startIndex": str(start_index),
                })
                nvd_data = _http_get_json(f"{NVD_API_URL}?{params}", headers=headers, timeout=25)
                batch = list(nvd_data.get("vulnerabilities") or [])
                if not batch:
                    break
                raw_vulns.extend(batch)
                total_results = int(nvd_data.get("totalResults") or len(raw_vulns))
                start_index += len(batch)
                if start_index >= total_results:
                    break
            parsed_nvd: list[dict[str, Any]] = []
            for item in raw_vulns:
                pub_str = str((item.get("cve") or {}).get("published") or "")
                allow_unscored = pub_str >= recent_unscored_cutoff
                parsed = _parse_nvd_entry(item, kev_ids, allow_unscored=allow_unscored)
                if parsed:
                    parsed_nvd.append(parsed)
            parsed_nvd.sort(key=lambda r: r.get("published") or "", reverse=True)
            new_emerging = parsed_nvd[:300]
        except urllib.error.HTTPError as exc:
            errors.append(f"NVD API HTTP {exc.code}: {exc.reason}")
        except Exception as exc:
            errors.append(f"NVD API fetch failed: {exc}")

        now_iso = datetime.now(timezone.utc).isoformat()
        with self._lock:
            if new_priority is not None:
                self._priority = new_priority
            if new_emerging is not None:
                self._emerging = new_emerging
            if new_priority is not None or new_emerging is not None:
                self._last_refreshed = now_iso
            self._last_error = "; ".join(errors)
        self._save_to_disk()
        return self.status()

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "last_refreshed": self._last_refreshed,
                "last_error": self._last_error,
                "priority_count": len(self._priority),
                "emerging_count": len(self._emerging),
                "refresh_interval_seconds": self.refresh_interval_seconds,
            }

    def get_recent(self, tab: str = "priority", *, force_refresh: bool = False) -> dict[str, Any]:
        tab_key = (tab or "priority").strip().lower()
        if tab_key not in {"priority", "emerging"}:
            tab_key = "priority"
        if force_refresh or (not self._priority and not self._emerging and not self._last_refreshed):
            self.refresh()
        with self._lock:
            items = list(self._priority if tab_key == "priority" else self._emerging)
            return {
                "tab": tab_key,
                "cves": items,
                "last_refreshed": self._last_refreshed,
                "last_error": self._last_error,
                "priority_count": len(self._priority),
                "emerging_count": len(self._emerging),
            }

    def find_cve(self, cve_id: str) -> dict[str, Any] | None:
        target = str(cve_id or "").strip().upper()
        with self._lock:
            for item in self._priority:
                if item.get("cve_id") == target:
                    return dict(item)
            for item in self._emerging:
                if item.get("cve_id") == target:
                    return dict(item)
        return None

    def lookup_cve(self, cve_id: str) -> dict[str, Any]:
        """Look up a specific CVE in cache first, then live via NVD API 2.0."""
        normalized = validate_cve_id(cve_id)
        cached = self.find_cve(normalized)
        if cached:
            return cached
        with self._lock:
            kev_ids = {r["cve_id"] for r in self._priority if r.get("cve_id")}
        headers: dict[str, str] = {}
        nvd_key = os.environ.get("NVD_API_KEY", "").strip()
        if nvd_key:
            headers["apiKey"] = nvd_key
        params = urllib.parse.urlencode({"cveId": normalized})
        nvd_data = _http_get_json(f"{NVD_API_URL}?{params}", headers=headers, timeout=20)
        vulns = nvd_data.get("vulnerabilities") or []
        if not vulns:
            raise KeyError(f"{normalized} was not found in NVD yet.")
        parsed = _parse_nvd_entry(vulns[0], kev_ids, allow_unscored=True)
        if not parsed:
            raise KeyError(f"{normalized} could not be parsed from NVD response.")
        return parsed

    def _run_loop(self) -> None:
        # Initial warm refresh right after server boot (non-blocking to HTTP startup).
        if not self._stop_event.is_set():
            self.refresh()
        while not self._stop_event.wait(self.refresh_interval_seconds):
            self.refresh()

    def start_background_refresh(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run_loop, name="cve-feed-refresh", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()


# ---------------------------------------------------------------------------
# Stage 2: SPL Builders (raw strings to preserve regex backslashes cleanly)
# ---------------------------------------------------------------------------

def build_q1_spl(cve_id: str) -> str:
    cve_lower = validate_cve_id(cve_id).lower()
    return (
        f'search index=tenable sourcetype=tenable:sc:vuln state=open cve="*{cve_lower}*" '
        "| stats latest(_time) as last_seen, latest(dnsName) as hostname, latest(pluginName) as pluginName, "
        "latest(vprScore) as vprScore, latest(vpr_score) as vpr_score, "
        "latest(exploitAvailable) as exploitAvailable, latest(exploitFrameworks) as exploitFrameworks, "
        "latest(ssvcOnKev) as ssvcOnKev, latest(firstSeen) as firstSeen by dest_ip, pluginID "
        '| eval vpr=coalesce(vprScore, vpr_score, "n/a") '
        '| eval last_seen=strftime(last_seen, "%Y-%m-%d %H:%M") '
        "| table dest_ip, hostname, pluginID, pluginName, vpr, exploitAvailable, exploitFrameworks, ssvcOnKev, firstSeen, last_seen "
        "| sort dest_ip"
    )


def build_q2_spl(product_keyword: str) -> str:
    kw = validate_product_keyword(product_keyword)
    kw_rex = re.escape(kw).replace('"', '\\"')
    return (
        rf'search index=tenable sourcetype=tenable:sc:vuln pluginID IN (20811, 22869, 10107, 22964) "{kw}" '
        "| stats latest(_time) as last_scanned, latest(pluginText) as pluginText, latest(dnsName) as hostname by dest_ip, pluginID "
        rf'| rex field=pluginText max_match=0 "(?i)(?<matched_software>[^\r\n]*{kw_rex}[^\r\n]*)" '
        "| mvexpand matched_software "
        "| eval matched_software=trim(matched_software) "
        r'| rex field=matched_software "\[version\s+(?<win_ver>[^\]]+)\]" '
        rf'| rex field=matched_software "(?i){kw_rex}[^\|]*-(?<nix_ver>\d+\.\d+[^\|]*)\|" '
        r'| rex field=matched_software "/(?<http_ver>\d+\.\d+[^\s\r\n]*)" '
        '| eval detected_version=coalesce(win_ver, nix_ver, http_ver, "unknown") '
        '| eval last_scanned=strftime(last_scanned, "%Y-%m-%d %H:%M") '
        "| dedup dest_ip, detected_version "
        "| table dest_ip, hostname, pluginID, detected_version, matched_software, last_scanned "
        "| sort dest_ip"
    )


def build_q1_plugins_spl(cve_id: str) -> str:
    """Check whether Tenable has published detection plugins for this CVE."""
    cve_lower = validate_cve_id(cve_id).lower()
    return (
        f'search index=tenable sourcetype=tenable:sc:plugin cve="*{cve_lower}*" '
        "| stats latest(_time) as last_seen, latest(name) as pluginName, latest(pluginName) as altName, "
        "latest(family.name) as family, latest(cve) as cve by id "
        '| eval pluginName=coalesce(pluginName, altName, "unnamed") '
        '| eval last_seen=strftime(last_seen, "%Y-%m-%d %H:%M") '
        "| table id, pluginName, family, cve, last_seen "
        "| sort - last_seen | head 25"
    )


def build_q3_spl(cve_id: str, uri_or_pattern: str = "") -> str:
    cve = validate_cve_id(cve_id)
    uri = sanitize_uri_pattern(uri_or_pattern)
    match_clause = f'("{cve}" OR "{uri}")' if uri else f'"{cve}"'
    return (
        f"search index IN (citrix, f5_bigip, nix) {match_clause} "
        '| eval src=coalesce(src_ip, src, clientip, c_ip, "unknown") '
        '| eval dest=coalesce(dest_ip, dest, host, "unknown") '
        '| eval uri=coalesce(uri_path, uri, url, cs_uri_stem, "n/a") '
        '| eval action=coalesce(action, status, http_status, "n/a") '
        "| stats count as hits, dc(src) as unique_sources, values(src) as sample_sources, "
        "values(uri) as sample_uris, values(action) as actions, latest(_time) as last_seen by index, sourcetype, dest "
        '| eval last_seen=strftime(last_seen, "%Y-%m-%d %H:%M") '
        "| sort - hits"
    )


# ---------------------------------------------------------------------------
# Stage 2: Verdict Matrix & Version Grouping
# ---------------------------------------------------------------------------

def summarize_q2_versions(q2_rows: list[dict[str, Any]], version_range: str = "") -> list[dict[str, Any]]:
    """Group Q2 per-host rows into Variant B summary cards with exposure classification."""
    groups: dict[str, dict[str, Any]] = {}
    for row in q2_rows:
        version = str(row.get("detected_version") or "unknown").strip() or "unknown"
        matched = str(row.get("matched_software") or "")
        ip = str(row.get("dest_ip") or "").strip()
        host = str(row.get("hostname") or "").strip()
        entry = groups.setdefault(
            version,
            {
                "detected_version": version,
                "ips": set(),
                "hosts": set(),
                "embedded_or_backported": False,
                "sample_software": matched[:160],
            },
        )
        if ip:
            entry["ips"].add(ip)
        if host:
            entry["hosts"].add(host)
        if is_embedded_or_backported(version, matched):
            entry["embedded_or_backported"] = True

    summary: list[dict[str, Any]] = []
    for version, entry in groups.items():
        if entry["embedded_or_backported"]:
            classification = "needs_verification"
        else:
            in_range = is_version_in_range(version, version_range)
            if in_range is True:
                classification = "likely_exposed"
            elif in_range is False:
                classification = "not_in_range"
            else:
                classification = "needs_verification"
        summary.append({
            "detected_version": version,
            "host_count": len(entry["ips"]) or len(entry["hosts"]),
            "sample_ips": sorted(entry["ips"])[:10],
            "sample_hosts": sorted(entry["hosts"])[:10],
            "classification": classification,
            "embedded_or_backported": entry["embedded_or_backported"],
            "sample_software": entry["sample_software"],
        })
    summary.sort(key=lambda item: item["host_count"], reverse=True)
    return summary


def classify_exposure(
    q1_rows: list[dict[str, Any]],
    q2_rows: list[dict[str, Any]],
    q3_rows: list[dict[str, Any]],
    *,
    version_range: str = "",
    is_os_cve: bool = False,
) -> dict[str, Any]:
    """Deterministic ground-truth exposure verdict matrix."""
    version_summary = summarize_q2_versions(q2_rows, version_range)
    q1_count = len(q1_rows)
    q2_count = len(q2_rows)
    q3_count = len(q3_rows)

    q1_hosts = {str(r.get("dest_ip") or r.get("hostname") or "").strip() for r in q1_rows if r.get("dest_ip") or r.get("hostname")}
    q2_hosts = {str(r.get("dest_ip") or r.get("hostname") or "").strip() for r in q2_rows if r.get("dest_ip") or r.get("hostname")}
    likely_exposed_hosts = sum(
        v["host_count"] for v in version_summary if v["classification"] == "likely_exposed"
    )
    needs_verification_hosts = sum(
        v["host_count"] for v in version_summary if v["classification"] == "needs_verification"
    )

    if q3_count > 0:
        status = "CRITICAL — Active Probing/Exploitation Detected"
        severity = "CRITICAL"
        next_action = (
            "Escalate to Incident Response immediately; validate source IPs on Citrix/F5/WAF "
            "and isolate or block active sources."
        )
    elif q1_count > 0:
        status = "CONFIRMED — Vulnerable Hosts Identified"
        severity = "HIGH"
        next_action = (
            "Ticket affected dest_ip/hostname owners with Tenable pluginID and VPR score "
            "for prioritized patching."
        )
    elif likely_exposed_hosts > 0:
        status = "HIGH — Day-0 Software Exposure (No Plugin Yet)"
        severity = "HIGH"
        next_action = (
            "Notify asset owners using matched_software version evidence and verify patch/mitigation status "
            "until Tenable releases a detection plugin."
        )
    elif q2_count > 0:
        status = "NEEDS VERIFICATION — Bundled or Backported Version"
        severity = "MEDIUM"
        next_action = (
            "Review embedded/backported packages (e.g., RHEL RPMs or vendor wrappers) against vendor advisories "
            "to confirm whether the CVE is patched."
        )
    elif is_os_cve:
        status = "OS / KERNEL CVE — Manual Pivot Required"
        severity = "MEDIUM"
        next_action = (
            "Wide 20811/22869 app pivot was skipped because this CPE targets an OS/kernel. "
            "Check OS Edition / kernel version (e.g., uname or osedition.dod.mil) directly."
        )
    else:
        status = "LOW / NO EXPOSURE DETECTED"
        severity = "LOW"
        next_action = (
            "No confirmed hits, inventory matches, or active exploitation indicators found. "
            "Re-check if software is outside standard Tenable inventory."
        )

    return {
        "exposure_status": status,
        "severity": severity,
        "recommended_next_action": next_action,
        "version_summary": version_summary,
        "stats": {
            "q1_hits": q1_count,
            "q1_unique_hosts": len(q1_hosts),
            "q2_hits": q2_count,
            "q2_unique_hosts": len(q2_hosts),
            "q2_likely_exposed": likely_exposed_hosts,
            "q2_needs_verification": needs_verification_hosts,
            "q3_hits": q3_count,
        },
    }


# ---------------------------------------------------------------------------
# Stage 2: Tokenized LLM Executive Report (Zero Raw Identifier Leakage)
# ---------------------------------------------------------------------------

CVE_REPORT_SYSTEM_PROMPT = """You are a senior SOC vulnerability analyst writing a concise executive CVE exposure report.
Return valid JSON only with these keys:
{
  "executive_summary": "2-4 sentence plain-language summary of exposure and urgency.",
  "business_impact": "1-2 sentences on operational/security impact.",
  "exposed_assets_summary": "Brief summary referencing ONLY the placeholder tokens already in the evidence (e.g. [HOST_1], [IP_1]).",
  "remediation_steps": ["concrete fix step 1", "step 2", "step 3"],
  "prioritized_actions": ["immediate action 1", "action 2"]
}
Never ask for, guess, or invent real hostnames, IP addresses, or usernames. Keep the ground-truth exposure_status unchanged.
"""


def _build_deterministic_report(
    cve_id: str,
    product_keyword: str,
    verdict: dict[str, Any],
    q1_rows: list[dict[str, Any]],
    q2_rows: list[dict[str, Any]],
    q3_rows: list[dict[str, Any]],
    cve_meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    stats = verdict["stats"]
    meta = cve_meta or {}
    req_action = str(meta.get("required_action") or "").strip()
    due_date = str(meta.get("due_date") or "").strip()
    hosts_preview: list[str] = []
    for row in (q1_rows + q2_rows)[:10]:
        label = str(row.get("hostname") or row.get("dest_ip") or "").strip()
        if label and label not in hosts_preview:
            hosts_preview.append(label)

    exec_summary = (
        f"Exposure assessment for {cve_id} ({product_keyword}) returned status: "
        f"{verdict['exposure_status']}. "
        f"Confirmed Tenable hits: {stats['q1_hits']} ({stats['q1_unique_hosts']} hosts); "
        f"Day-0 inventory matches: {stats['q2_hits']} ({stats['q2_unique_hosts']} hosts); "
        f"Active exploitation indicators (72h): {stats['q3_hits']}."
    )
    impact = (
        f"Severity assessed as {verdict['severity']}. "
        + (f"CISA KEV due date: {due_date}. " if due_date else "")
        + "Review exposed systems promptly to reduce exploitation risk."
    )
    assets_text = (
        f"Top identified hosts ({len(hosts_preview)} shown): " + ", ".join(hosts_preview)
        if hosts_preview
        else "No affected hosts were identified in the current Splunk query window."
    )
    remediation = [
        req_action if req_action else f"Upgrade {product_keyword} on affected assets to a patched version per vendor advisory.",
        "Confirm mitigation with a follow-up Tenable credentialed scan.",
        "Validate embedded/bundled or RHEL backported packages against vendor security advisories before closing.",
    ]
    actions = [
        verdict["recommended_next_action"],
        "Re-run this CVE Hunt after remediation or once Tenable publishes an updated plugin.",
    ]
    return {
        "executive_summary": exec_summary,
        "business_impact": impact,
        "exposed_assets_summary": assets_text,
        "remediation_steps": remediation,
        "prioritized_actions": actions,
    }


def _restore_report_values(obj: Any, vault: TokenVault) -> Any:
    if isinstance(obj, str):
        return vault.restore(obj)
    if isinstance(obj, list):
        return [_restore_report_values(item, vault) for item in obj]
    if isinstance(obj, dict):
        return {k: _restore_report_values(v, vault) for k, v in obj.items()}
    return obj


def generate_executive_report(
    cve_id: str,
    product_keyword: str,
    verdict: dict[str, Any],
    q1_rows: list[dict[str, Any]],
    q2_rows: list[dict[str, Any]],
    q3_rows: list[dict[str, Any]],
    *,
    cve_meta: dict[str, Any] | None = None,
    model_name: str | None = None,
    provider: Any | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Generate an executive report with TokenVault redaction and local restoration.

    Returns (restored_report, metadata).
    """
    vault = TokenVault(f"cve-hunt-{cve_id}-{uuid.uuid4().hex[:8]}")
    try:
        # Intern known host/IP fields explicitly so they are always tokenized.
        for row in q1_rows + q2_rows:
            if row.get("dest_ip"):
                vault.intern("IP", str(row["dest_ip"]))
            if row.get("hostname"):
                vault.intern("HOST", str(row["hostname"]))
        for row in q3_rows:
            if row.get("dest"):
                val = str(row["dest"])
                vault.intern("IP" if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", val) else "HOST", val)

        raw_evidence = {
            "cve_id": cve_id,
            "product_keyword": product_keyword,
            "cve_summary": (cve_meta or {}).get("impact_summary", ""),
            "is_kev": bool((cve_meta or {}).get("is_kev")),
            "due_date": (cve_meta or {}).get("due_date", ""),
            "required_action": (cve_meta or {}).get("required_action", ""),
            "verdict": verdict,
            "q1_sample": q1_rows[:25],
            "q2_sample": q2_rows[:25],
            "q3_sample": q3_rows[:25],
        }
        redacted_evidence = redact_payload(raw_evidence, vault)
        redaction_info = summarize_redaction(vault)

        llm_provider = provider
        if llm_provider is None:
            if model_name and model_name.strip().lower() in {"mock", "offline", "deterministic"}:
                llm_provider = build_provider("mock")
            else:
                llm_provider = build_provider(None)

        provider_name = getattr(llm_provider, "name", "unknown")
        # If provider is mock/offline, use the crisp deterministic CVE report directly.
        if provider_name == "mock":
            report = _build_deterministic_report(
                cve_id, product_keyword, verdict, q1_rows, q2_rows, q3_rows, cve_meta=cve_meta
            )
            return report, {
                "provider": provider_name,
                "used_llm": False,
                "redacted_token_count": redaction_info.token_count,
                "redacted_kinds": redaction_info.kinds,
            }

        response = llm_provider.complete_json(
            CVE_REPORT_SYSTEM_PROMPT,
            json.dumps(redacted_evidence, indent=2),
        )
        if not isinstance(response, dict) or not response.get("executive_summary"):
            raise ValueError("LLM response missing executive_summary")
        restored = _restore_report_values(
            {
                "executive_summary": str(response.get("executive_summary") or ""),
                "business_impact": str(response.get("business_impact") or ""),
                "exposed_assets_summary": str(response.get("exposed_assets_summary") or ""),
                "remediation_steps": list(response.get("remediation_steps") or []),
                "prioritized_actions": list(response.get("prioritized_actions") or []),
            },
            vault,
        )
        return restored, {
            "provider": provider_name,
            "used_llm": True,
            "redacted_token_count": redaction_info.token_count,
            "redacted_kinds": redaction_info.kinds,
        }
    except Exception as exc:
        fallback = _build_deterministic_report(
            cve_id, product_keyword, verdict, q1_rows, q2_rows, q3_rows, cve_meta=cve_meta
        )
        return fallback, {
            "provider": "deterministic-fallback",
            "used_llm": False,
            "error": str(exc),
            "redacted_token_count": len(vault.tokens()),
            "redacted_kinds": {},
        }
    finally:
        vault.close()


# ---------------------------------------------------------------------------
# Stage 2: Parallel 3-Query Splunk REST Fan-Out
# ---------------------------------------------------------------------------

def run_cve_investigation(
    cve_id: str,
    product_keyword: str,
    splunk_client_factory: Callable[[], Any],
    *,
    version_range: str = "",
    uri_or_pattern: str = "",
    lookback_days: int = 7,
    is_os_cve: bool = False,
    cve_meta: dict[str, Any] | None = None,
    model_name: str | None = None,
    llm_provider: Any | None = None,
) -> dict[str, Any]:
    """Execute Q1, Q2, and Q3 in parallel via Splunk jobs/export and return a unified report."""
    cve = validate_cve_id(cve_id)
    keyword = validate_product_keyword(product_keyword)
    uri = sanitize_uri_pattern(uri_or_pattern)
    days = max(1, min(int(lookback_days or 7), 30))
    earliest_inv = f"-{days}d"

    q1_spl = build_q1_spl(cve)
    q1_plugins_spl = build_q1_plugins_spl(cve)
    q2_spl = "" if is_os_cve else build_q2_spl(keyword)
    q3_spl = build_q3_spl(cve, uri)

    def _exec(label: str, spl: str, earliest: str) -> list[dict[str, Any]]:
        client = splunk_client_factory()
        res = client.search(label, spl, earliest, "now")
        rows = getattr(res, "rows", None)
        if rows is None and isinstance(res, dict):
            rows = res.get("rows")
        return list(rows or [])

    results: dict[str, list[dict[str, Any]]] = {"q1": [], "q1_plugins": [], "q2": [], "q3": []}
    query_errors: dict[str, str] = {}

    tasks: dict[str, tuple[str, str, str]] = {
        "q1": (f"cve-hunt-q1-{cve}", q1_spl, earliest_inv),
        "q1_plugins": (f"cve-hunt-plugins-{cve}", q1_plugins_spl, "-30d"),
        "q3": (f"cve-hunt-q3-{cve}", q3_spl, "-72h"),
    }
    if not is_os_cve:
        tasks["q2"] = (f"cve-hunt-q2-{cve}", q2_spl, earliest_inv)

    started_at = time.monotonic()
    with ThreadPoolExecutor(max_workers=4) as pool:
        future_map = {
            pool.submit(_exec, name, spl, earliest): key
            for key, (name, spl, earliest) in tasks.items()
        }
        for future in as_completed(future_map):
            key = future_map[future]
            try:
                results[key] = future.result()
            except Exception as exc:
                query_errors[key] = str(exc)
    elapsed_ms = int((time.monotonic() - started_at) * 1000)

    verdict = classify_exposure(
        results["q1"],
        results["q2"],
        results["q3"],
        version_range=version_range,
        is_os_cve=is_os_cve,
    )
    plugin_count = len(results["q1_plugins"])
    verdict["stats"]["q1_plugins_count"] = plugin_count
    verdict["plugin_coverage_note"] = (
        f"Tenable plugin(s) exist ({plugin_count} found in tenable:sc:plugin), 0 hosts vulnerable in tenable:sc:vuln."
        if plugin_count > 0 and verdict["stats"]["q1_hits"] == 0
        else (
            f"Tenable plugin(s) exist ({plugin_count} found in tenable:sc:plugin)."
            if plugin_count > 0
            else "No Tenable plugin found in tenable:sc:plugin yet (Day-0 coverage gap)."
        )
    )
    executive_report, report_meta = generate_executive_report(
        cve,
        keyword,
        verdict,
        results["q1"],
        results["q2"],
        results["q3"],
        cve_meta=cve_meta,
        model_name=model_name,
        provider=llm_provider,
    )

    return {
        "cve_id": cve,
        "product_keyword": keyword,
        "version_range": version_range,
        "uri_or_pattern": uri,
        "is_os_cve": is_os_cve,
        "lookback_days": days,
        "elapsed_ms": elapsed_ms,
        "verdict": verdict,
        "executive_report": executive_report,
        "report_meta": report_meta,
        "queries": {
            "q1_confirmed": {"spl": q1_spl, "count": len(results["q1"]), "rows": results["q1"][:100]},
            "q1_plugins": {"spl": q1_plugins_spl, "count": plugin_count, "rows": results["q1_plugins"][:25]},
            "q2_inventory": {
                "spl": q2_spl,
                "skipped": is_os_cve,
                "count": len(results["q2"]),
                "rows": results["q2"][:100],
            },
            "q3_exploitation": {"spl": q3_spl, "count": len(results["q3"]), "rows": results["q3"][:100]},
        },
        "query_errors": query_errors,
    }

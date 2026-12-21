from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

INVESTIGATOR_DIR = Path(__file__).resolve().parent.parent
if str(INVESTIGATOR_DIR) not in sys.path:
    sys.path.insert(0, str(INVESTIGATOR_DIR))

import cve_hunt


class _FakeResult:
    def __init__(self, rows):
        self.rows = rows


class _FakeSplunkClient:
    def __init__(self, mapping):
        self.mapping = mapping
        self.calls = []

    def search(self, name, spl, earliest, latest):
        self.calls.append((name, spl, earliest, latest))
        for key, rows in self.mapping.items():
            if key in name:
                return _FakeResult(rows)
        return _FakeResult([])


class _CapturingLLMProvider:
    name = "capturing-llm"

    def __init__(self):
        self.last_user = ""

    def complete_json(self, system, user):
        self.last_user = user
        return {
            "executive_summary": "Host [HOST_1] ([IP_1]) is affected by this CVE.",
            "business_impact": "Remote code execution risk on [HOST_1].",
            "exposed_assets_summary": "Impacted asset: [HOST_1] at [IP_1].",
            "remediation_steps": ["Patch affected package on [HOST_1]."],
            "prioritized_actions": ["Isolate or patch [IP_1] immediately."],
        }


class CveHuntTests(unittest.TestCase):
    def test_validation_and_sanitization(self):
        self.assertEqual(cve_hunt.validate_cve_id("cve-2026-125632"), "CVE-2026-125632")
        self.assertEqual(cve_hunt.validate_cve_id("2026-125632"), "CVE-2026-125632")
        self.assertTrue(cve_hunt.validate_cve_id("125632").endswith("-125632"))
        with self.assertRaises(ValueError):
            cve_hunt.validate_cve_id("CVE-2026-1; delete")
        self.assertEqual(cve_hunt.validate_product_keyword("Apache Tomcat"), "Apache Tomcat")
        with self.assertRaises(ValueError):
            cve_hunt.validate_product_keyword('tomcat") | delete')
        with self.assertRaises(ValueError):
            cve_hunt.validate_product_keyword("a")
        self.assertEqual(cve_hunt.sanitize_uri_pattern(""), "")
        self.assertEqual(cve_hunt.sanitize_uri_pattern('/manager/"html'), r'/manager/\"html')

    def test_spl_builders(self):
        q1 = cve_hunt.build_q1_spl("CVE-2026-125632")
        self.assertIn('cve="*cve-2026-125632*"', q1)
        self.assertIn("sourcetype=tenable:sc:vuln", q1)

        q2 = cve_hunt.build_q2_spl("tomcat")
        self.assertIn("pluginID IN (20811, 22869, 10107, 22964)", q2)
        self.assertIn(r"[^\r\n]*tomcat[^\r\n]*", q2)
        self.assertIn(r"\[version\s+(?<win_ver>[^\]]+)\]", q2)

        q3_plain = cve_hunt.build_q3_spl("CVE-2026-125632")
        self.assertIn('"CVE-2026-125632"', q3_plain)
        self.assertNotIn(" OR ", q3_plain)

        q3_uri = cve_hunt.build_q3_spl("CVE-2026-125632", "/manager/html")
        self.assertIn('("CVE-2026-125632" OR "/manager/html")', q3_uri)

    def test_embedded_backport_and_version_range(self):
        self.assertTrue(cve_hunt.is_embedded_or_backported("9.0.123-1.el8_10", "tomcat-9.0.123-1.el8_10"))
        self.assertTrue(cve_hunt.is_embedded_or_backported("14.3.4.5236", "shared.tp.aurora.tomcat"))
        self.assertTrue(cve_hunt.is_embedded_or_backported("unknown", "tomcat"))
        self.assertFalse(cve_hunt.is_embedded_or_backported("9.0.120", "Apache Tomcat 9.0.120"))

        self.assertTrue(cve_hunt.is_version_in_range("9.0.120", "< 9.0.125"))
        self.assertFalse(cve_hunt.is_version_in_range("9.0.125", "< 9.0.125"))
        self.assertTrue(cve_hunt.is_version_in_range("9.0.120", ">= 9.0 < 9.0.125"))
        self.assertFalse(cve_hunt.is_version_in_range("8.5.90", ">= 9.0 < 9.0.125"))

    def test_keyword_picker_avoids_generic_vendor(self):
        self.assertEqual(cve_hunt._pick_suggested_keyword("Apache", "Apache Tomcat"), "tomcat")
        self.assertEqual(cve_hunt._pick_suggested_keyword("Microsoft", "Microsoft"), "")
        self.assertEqual(
            cve_hunt._extract_keyword_from_description("A vulnerability in Samba before 4.21 allows remote code execution."),
            "samba",
        )

    def test_nvd_os_cve_detection(self):
        cve_obj = {
            "configurations": [
                {
                    "nodes": [
                        {
                            "cpeMatch": [
                                {
                                    "vulnerable": True,
                                    "criteria": "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*",
                                    "versionEndExcluding": "6.6.15",
                                }
                            ]
                        }
                    ]
                }
            ]
        }
        products, ver, is_os = cve_hunt._extract_nvd_cpe_info(cve_obj)
        self.assertTrue(is_os)
        self.assertEqual(ver, "< 6.6.15")
        self.assertIn("linux kernel", products)

    def test_verdict_matrix(self):
        # Q3 > 0 => CRITICAL
        v = cve_hunt.classify_exposure([], [], [{"hits": 3}])
        self.assertEqual(v["severity"], "CRITICAL")
        # Q1 > 0 => CONFIRMED
        v = cve_hunt.classify_exposure([{"dest_ip": "10.0.0.1"}], [], [])
        self.assertTrue(v["exposure_status"].startswith("CONFIRMED"))
        # Q2 clean version in range => HIGH
        v = cve_hunt.classify_exposure(
            [],
            [{"dest_ip": "10.0.0.2", "detected_version": "9.0.120", "matched_software": "Apache Tomcat 9.0.120"}],
            [],
            version_range="< 9.0.125",
        )
        self.assertTrue(v["exposure_status"].startswith("HIGH"))
        # Q2 backported/embedded => NEEDS VERIFICATION
        v = cve_hunt.classify_exposure(
            [],
            [{"dest_ip": "10.0.0.3", "detected_version": "9.0.123-1.el8_10", "matched_software": "tomcat-9.0.123-1.el8_10"}],
            [],
            version_range="< 9.0.125",
        )
        self.assertTrue(v["exposure_status"].startswith("NEEDS VERIFICATION"))
        # All 0 => LOW
        v = cve_hunt.classify_exposure([], [], [])
        self.assertTrue(v["exposure_status"].startswith("LOW"))

    def test_parallel_investigation_redacts_before_llm_and_restores_locally(self):
        fake_client = _FakeSplunkClient({
            "q1": [{"dest_ip": "10.20.30.40", "hostname": "web-prod-01.corp.local", "pluginID": "99999"}],
            "plugins": [{"id": "99999", "pluginName": "Tomcat RCE"}],
            "q2": [{"dest_ip": "10.20.30.40", "hostname": "web-prod-01.corp.local", "detected_version": "9.0.120", "matched_software": "Apache Tomcat 9.0.120"}],
            "q3": [],
        })
        capturing_llm = _CapturingLLMProvider()
        result = cve_hunt.run_cve_investigation(
            "CVE-2026-125632",
            "tomcat",
            lambda: fake_client,
            version_range="< 9.0.125",
            llm_provider=capturing_llm,
        )
        self.assertEqual(len(fake_client.calls), 4)
        self.assertEqual(result["verdict"]["stats"]["q1_plugins_count"], 1)
        # Raw IP and hostname MUST NOT appear in the LLM request payload.
        self.assertNotIn("10.20.30.40", capturing_llm.last_user)
        self.assertNotIn("web-prod-01.corp.local", capturing_llm.last_user)
        # Restored report SHOULD contain local values.
        self.assertIn("10.20.30.40", result["executive_report"]["exposed_assets_summary"])
        self.assertIn("web-prod-01.corp.local", result["executive_report"]["executive_summary"])
        self.assertGreaterEqual(result["report_meta"]["redacted_token_count"], 2)

    def test_feed_cache_keeps_stale_on_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache_file = Path(tmp) / "cve_feed_cache.json"
            cache_file.write_text(json.dumps({
                "last_refreshed": "2026-12-20T00:00:00+00:00",
                "last_error": "",
                "priority": [{"cve_id": "CVE-2026-11111", "published": "2026-12-20", "is_kev": True}],
                "emerging": [],
            }), encoding="utf-8")
            cache = cve_hunt.CveFeedCache(cache_path=cache_file, auto_start=False)
            with mock.patch("cve_hunt._http_get_json", side_effect=OSError("network down")):
                cache.refresh()
            recent = cache.get_recent("priority")
            self.assertEqual(len(recent["cves"]), 1)
            self.assertEqual(recent["cves"][0]["cve_id"], "CVE-2026-11111")
            self.assertIn("fetch failed", recent["last_error"])


if __name__ == "__main__":
    unittest.main()

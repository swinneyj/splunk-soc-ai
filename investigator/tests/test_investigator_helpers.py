import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).parents[1]
spec = importlib.util.spec_from_file_location("investigator_helpers", ROOT / "investigator_helpers.py")
helpers = importlib.util.module_from_spec(spec)
spec.loader.exec_module(helpers)


class HelperTests(unittest.TestCase):
    def setUp(self):
        self.policy = helpers.load_policy(ROOT / "policy.json")

    def test_normalizes_fqdn_and_sid_user(self):
        entity = helpers.normalize_entities({"src_host": "wkstn-0120.example.invalid", "user": "'S-1-5-21-1'\nTEST\\admin.test"})
        self.assertEqual(entity["host_short"], "wkstn-0120")
        self.assertEqual(entity["user_short"], "admin.test")

    def test_allows_only_saved_search_metadata_rest_endpoint(self):
        valid, _, errors = helpers.validate_spl("| rest /servicesNS/-/-/saved/searches splunk_server=local | head 1", self.policy)
        self.assertTrue(valid, errors)
        valid, _, errors = helpers.validate_spl("| rest /services/authentication/users", self.policy)
        self.assertFalse(valid)
        self.assertIn("Unapproved REST endpoint", errors[0])

    def test_rejects_unresolved_drilldown_token(self):
        rendered, errors = helpers.render_safe_drilldown('index=Windows host="$missing$"', {}, self.policy)
        self.assertIsNone(rendered)
        self.assertIn("Unresolved drilldown token", errors[0])

    def test_renders_prompt_with_policy_and_metadata(self):
        prompt = helpers.render_system_prompt(ROOT / "gateway_system_prompt.txt", ROOT / "environment_context.md", self.policy, {"cron_schedule": "0 2 * * *"})
        self.assertIn("0 2 * * *", prompt)
        self.assertIn("dns_resolution_map_v2.csv", prompt)
        self.assertNotIn("{{ENVIRONMENT_CONTEXT}}", prompt)


if __name__ == "__main__":
    unittest.main()

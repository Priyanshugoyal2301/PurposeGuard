import json
import unittest
from unittest.mock import patch

from purposeguard.verify_release import _checks, _dashboard, verify


class VerifyReleaseTests(unittest.TestCase):
    def test_smoke_list_is_fixed_and_excludes_recursive_suite(self):
        self.assertNotIn("unit_suite", [name for name, *_ in _checks(True)])
        names = [name for name, *_ in _checks(False)]
        self.assertEqual(names[0], "unit_suite")
        self.assertIn("identity_unknown", names)
        self.assertIn("offline_dashboard", names)
        self.assertIn("witness_score_only", names)
        self.assertIn("guided_preview", names)
        self.assertIn("guided_export", names)
        self.assertIn("guided_blocked", names)
        self.assertIn("guided_html_preview", names)
        self.assertIn("guided_html_blocked", names)

    @patch("purposeguard.verify_release._checks")
    @patch("purposeguard.verify_release._invoke")
    def test_validates_expected_nonzero_exit_and_payload(self, invoke, checks):
        checks.return_value = [
            ("expected_change", ("fixed",), 1, lambda text: json.loads(text)["reason"] == "scope_changed"),
            ("bad_payload", ("fixed",), 0, lambda text: json.loads(text)["expected"]),
            ("bad_exit", ("fixed",), 0, lambda text: True),
        ]
        invoke.side_effect = [(1, '{"reason":"scope_changed"}'), (0, '{"private":"redacted"}'), (2, "private")]
        result = verify(True)
        self.assertEqual([row["passed"] for row in result["checks"]], [True, False, False])
        self.assertFalse(result["passed"])
        self.assertNotIn("private", json.dumps(result))

    def test_dashboard_rejects_scripts_and_external_navigation(self):
        title = "Actual preview Actual export: allow policy Policy-only replay: deny policy default-src 'none'"
        known = title + "<details></details>" * 6
        self.assertTrue(_dashboard(known))
        self.assertFalse(_dashboard(known + "<script></script>"))
        self.assertFalse(_dashboard(known + '<a href="https://example.invalid">external</a>'))

    @patch("purposeguard.verify_release._checks")
    @patch("purposeguard.verify_release._invoke")
    def test_short_grouped_argv_output_does_not_raise_or_leak(self, invoke, checks):
        from purposeguard.verify_release import _grouped
        record = {"case": "private", "P": [], "B2": [], "expected": ["violation"]}
        invoke.return_value = (0, json.dumps({"cases": [record] * 4}))
        checks.return_value = [("grouped_v2", ("fixed",), 0, lambda text: _grouped(json.loads(text)))]
        data = verify(True)
        self.assertEqual(data["checks"], [{"check": "grouped_v2", "passed": False}])
        self.assertNotIn("private", json.dumps(data))

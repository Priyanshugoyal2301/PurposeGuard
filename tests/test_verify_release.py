import json
import tempfile
import unittest
from unittest.mock import patch

from purposeguard.verify_release import ROOT, _checks, _dashboard, _invoke, _walkthrough_snapshot, verify


class VerifyReleaseTests(unittest.TestCase):
    def test_smoke_list_is_fixed_and_excludes_recursive_suite(self):
        self.assertNotIn("unit_suite", [name for name, *_ in _checks(True)])
        names = [name for name, *_ in _checks(False)]
        self.assertEqual(names[0], "unit_suite")
        self.assertIn("identity_unknown", names)
        self.assertIn("offline_dashboard", names)
        self.assertIn(("walkthrough_snapshot", ("purposeguard", "compare", "--walkthrough"), 0),
                      [check[:3] for check in _checks(True)])
        self.assertIn("witness_score_only", names)
        self.assertIn("guided_preview", names)
        self.assertIn("guided_export", names)
        self.assertIn("guided_blocked", names)
        self.assertIn("guided_html_preview", names)
        self.assertIn("guided_html_blocked", names)

    def test_audit_cost_gate_uses_only_untimed_correctness_mode(self):
        for smoke_only in (False, True):
            calls = [row for row in _checks(smoke_only) if row[1][0] == "purposeguard.audit_overhead"]
            self.assertEqual(len(calls), 1)
            name, args, code, validate = calls[0]
            self.assertEqual((name, args, code), ("audit_cost_check_only", ("purposeguard.audit_overhead", "--check-only"), 0))
            self.assertTrue(validate('{"status":"functional_checks_passed","timed":false}'))
            self.assertFalse(validate('{"status":"functional_checks_passed","timed":true}'))
            self.assertFalse(validate('{"status":"failed","timed":false}'))

    @patch("purposeguard.verify_release.subprocess.run")
    def test_only_exact_unit_discovery_gets_extended_timeout(self, run):
        checks = list(_checks(False))
        unit_args = ("unittest", "discover", "-s", "tests", "-q")
        self.assertEqual(checks[0][1], unit_args)
        with tempfile.TemporaryDirectory() as scratch:
            _invoke(unit_args, scratch)
            self.assertEqual(run.call_args.kwargs["timeout"], 600)
            for args in [row[1] for row in checks[1:]] + [unit_args[:-1]]:
                with self.subTest(args=args):
                    _invoke(args, scratch)
                    self.assertEqual(run.call_args.kwargs["timeout"], 180)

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

    def test_shipped_walkthrough_gate_normalizes_crlf_but_rejects_changed_output(self):
        html = (ROOT / "demo" / "PurposeGuard-Comparison-Dashboard.html").read_text(encoding="utf-8")
        body = html.removesuffix("\n")
        self.assertTrue(_walkthrough_snapshot(body.replace("\n", "\r\n") + "\r\n"))
        self.assertFalse(_walkthrough_snapshot(body + "<!-- stale -->"))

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

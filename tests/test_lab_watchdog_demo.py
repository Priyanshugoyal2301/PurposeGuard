"""CLI tests for the fixed synthetic demo, including actual subprocess runs."""
import json
import subprocess
import sys
import unittest
from unittest.mock import patch

from purposeguard.lab_watchdog_demo import build_demo


class WatchdogDemoTests(unittest.TestCase):
    def invoke(self, *args, stdin=""):
        return subprocess.run(
            [sys.executable, "-B", "-m", "purposeguard.lab_watchdog_demo", *args],
            input=stdin, capture_output=True, text=True, timeout=15, check=False,
        )

    def test_demo_exercises_both_review_triggers_and_three_negative_cases(self):
        report = build_demo()
        expected = {
            "producer_loss": ("poweroff_after_stop_for_review", None, 1000),
            "stop_reserve": ("poweroff_after_stop_for_review", None, 240000),
            "guardian_loss": ("not_ready", "guardian_lost", None),
            "wrong_target": ("not_ready", "invalid_observation", 1000),
            "missing_off": ("not_ready", "stale", 1000),
        }
        self.assertEqual([item["scenario"] for item in report["cases"]], list(expected))
        self.assertEqual({item["scenario"]: (item["disposition"], item["reason"], item["trigger_elapsed_ms"])
                          for item in report["cases"]}, expected)
        for item in report["cases"]:
            self.assertEqual(set(item), {"scenario", "disposition", "reason", "trigger_elapsed_ms"})

    def test_scope_no_authority_or_identity_in_output(self):
        report = build_demo()
        self.assertEqual(set(report), {
            "schema_version", "cases", "simulated_only", "source_authenticated",
            "shutdown_confirmed", "qualification_ready", "launch_authorized", "stop_authorized",
        })
        self.assertEqual(report["schema_version"], "1")
        self.assertIs(report["simulated_only"], True)
        for flag in ("source_authenticated", "shutdown_confirmed", "qualification_ready",
                     "launch_authorized", "stop_authorized"):
            self.assertIs(report[flag], False)
        self.assertNotRegex(json.dumps(report), r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
        self.assertNotIn("PurposeGuard-Qualification-", json.dumps(report))

    def test_actual_module_invocation_is_deterministic(self):
        first, second = self.invoke(), self.invoke(stdin="private input not consumed\n")
        for result in (first, second):
            self.assertEqual(result.returncode, 0)
            self.assertEqual(result.stderr, "")
            self.assertEqual(json.loads(result.stdout), build_demo())
            self.assertLess(len(result.stdout.encode("utf-8")), 4096)
        self.assertEqual(first.stdout, second.stdout)

    def test_unexpected_model_flags_are_not_replaced_by_safe_demo_labels(self):
        from purposeguard.lab_watchdog_demo import _case
        report = _case("producer_loss", 1)
        for key in ("simulated_only", "launch_authorized", "stop_authorized", "shutdown_confirmed",
                    "source_authenticated", "qualification_ready"):
            with self.subTest(key=key), patch("purposeguard.lab_watchdog_demo._case",
                                              return_value={**report, key: not report[key]}):
                with self.assertRaisesRegex(ValueError, "^unexpected_review_flags$"):
                    build_demo()

    def test_any_argument_fails_without_echoing_input(self):
        for args in (("--help",), ("",), ("private-name\nsecret",), ("--target", "opaque-path")):
            with self.subTest(args=args):
                result = self.invoke(*args)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, "")
                self.assertEqual(result.stderr, "usage: python -m purposeguard.lab_watchdog_demo\n")


if __name__ == "__main__":
    unittest.main()

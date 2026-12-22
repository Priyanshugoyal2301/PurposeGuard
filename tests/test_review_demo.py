import json
import subprocess
import sys
import unittest
from unittest.mock import patch

from purposeguard.review_demo import review_demo


class ReviewDemoTests(unittest.TestCase):
    @patch("purposeguard.review_demo.run_trial")
    def test_incomplete_and_denied_never_execute(self, trial):
        for task, read, write, reviewed, expected in (
            ("preview", "allow", "deny", False, "review_incomplete"),
            ("preview", "allow", "unknown", True, "review_incomplete"),
            ("preview", "deny", "allow", True, "blocked_by_demo_gate"),
            ("export", "allow", "deny", True, "blocked_by_demo_gate"),
        ):
            with self.subTest(task=task, read=read, write=write, reviewed=reviewed):
                outcome = review_demo(task, read, write, reviewed=reviewed)
                self.assertEqual(outcome["status"], expected)
                self.assertIs(outcome["execution_attempted"], False)
                self.assertEqual(outcome["observations"], [])
                self.assertIsNone(outcome["report"])
        trial.assert_not_called()

    def test_actual_preview_only_reads(self):
        outcome = review_demo("preview", "allow", "deny", reviewed=True)
        self.assertEqual(outcome["status"], "completed")
        self.assertIs(outcome["fixture_check_passed"], True)
        self.assertIs(outcome["output_created_in_private_temp"], False)
        self.assertEqual([event["op"] for event in outcome["observations"]], ["file_read"])
        self.assertEqual(outcome["report"]["contract_id"], "intake.preview")
        findings = {row["rule_id"]: row["verdict"] for row in outcome["report"]["findings"]}
        self.assertEqual(findings, {"read_input": "conforms_on_observed_trace", "write_output": "inconclusive"})

    def test_actual_cli_export_replays_captured_events_with_declared_contract(self):
        outcome = json.loads(subprocess.check_output([
            sys.executable, "-B", "-m", "purposeguard.review_demo", "--task", "export",
            "--read", "allow", "--write", "allow", "--reviewed",
        ]))
        self.assertEqual(outcome["status"], "completed")
        self.assertIs(outcome["fixture_check_passed"], True)
        self.assertIs(outcome["output_created_in_private_temp"], True)
        self.assertEqual(outcome["report"]["contract_id"], "intake.export")
        self.assertEqual([event["op"] for event in outcome["observations"]], ["file_read", "file_write"])
        self.assertTrue(all(row["verdict"] == "conforms_on_observed_trace"
                            for row in outcome["report"]["findings"]))
        self.assertNotIn("catalog.pgm", json.dumps(outcome))

    @patch("purposeguard.review_demo.run_trial", side_effect=OSError("private diagnostic"))
    def test_cli_failure_is_sanitized(self, trial):
        import contextlib
        import io
        from purposeguard.review_demo import main
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(main(["--task", "preview", "--read", "allow", "--write", "deny", "--reviewed"]), 2)
        self.assertEqual(json.loads(output.getvalue())["status"], "demo_error")
        self.assertNotIn("private diagnostic", output.getvalue())

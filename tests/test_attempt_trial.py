import contextlib
import io
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

from purposeguard.attempt_trial import _coverage, main, run_trial


class AttemptTrialTests(unittest.TestCase):
    def test_read_write_separates_attempts_from_confirmed_outcomes(self):
        result = run_trial("read-write")
        self.assertTrue(result["fixture_check_passed"])
        self.assertEqual(result["audit_coverage"], "alias_attempts_only")
        self.assertEqual(result["audit_open_attempts"], [
            {"event": "open_attempt", "alias": "input"},
            {"event": "open_attempt", "alias": "output"},
        ])
        self.assertEqual(result["explicit_wrapper_outcomes"], [
            {"operation": "file_read", "alias": "input", "result": "success"},
            {"operation": "file_write", "alias": "output", "result": "success"},
        ])

    def test_missing_open_produces_no_confirmed_read(self):
        result = run_trial("missing")
        self.assertEqual(result["audit_open_attempts"], [{"event": "open_attempt", "alias": "missing"}])
        self.assertEqual(result["explicit_wrapper_outcomes"], [
            {"operation": "open", "alias": "missing", "result": "failure"},
            {"operation": "file_read", "alias": "missing", "result": "not_performed"},
        ])

    def test_open_without_read_produces_no_confirmed_read(self):
        result = run_trial("open-only")
        self.assertEqual(result["audit_open_attempts"], [{"event": "open_attempt", "alias": "input"}])
        self.assertEqual(result["explicit_wrapper_outcomes"], [
            {"operation": "open", "alias": "input", "result": "success"},
            {"operation": "file_read", "alias": "input", "result": "not_performed"},
        ])

    @patch("purposeguard.attempt_trial.subprocess.run", side_effect=subprocess.TimeoutExpired("private", 10))
    def test_timeout_is_redacted(self, _run):
        with patch.object(sys, "argv", ["attempt_trial", "missing"]):
            with contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(main(), 2)
        self.assertEqual(json.loads(output.getvalue())["error"]["code"], "attempt_trial_failed")
        self.assertNotIn("private", output.getvalue())

    @patch("purposeguard.attempt_trial.subprocess.run")
    def test_malformed_child_response_is_redacted(self, run):
        def write_malformed(*_args, stdout, **_kwargs):
            stdout.write(b'{"mode":"missing","private":"detail"}')
        run.side_effect = write_malformed
        with patch.object(sys, "argv", ["attempt_trial", "missing"]):
            with contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(main(), 2)
        self.assertEqual(json.loads(output.getvalue())["error"]["code"], "attempt_trial_failed")
        self.assertNotIn("private", output.getvalue())

    def test_incomplete_or_truncated_attempt_coverage_is_not_complete(self):
        self.assertEqual(_coverage("read-write", [{"alias": "input"}], False), "uncertain")
        self.assertEqual(_coverage("missing", [{"alias": "missing"}], True), "truncated")

    @patch("purposeguard.attempt_trial.subprocess.run")
    def test_parent_cleans_worker_storage_after_timeout(self, run):
        directories = []

        def placed_fixture_then_timeout(*_args, env, **_kwargs):
            root = Path(env["TMP"])
            subdir = root / "controlled-child"
            subdir.mkdir()
            (subdir / "fixture.txt").write_text("benign", encoding="utf-8")
            directories.append(root)
            raise subprocess.TimeoutExpired("private", 10)

        run.side_effect = placed_fixture_then_timeout
        with self.assertRaises(subprocess.TimeoutExpired):
            run_trial("read-write")
        self.assertEqual(len(directories), 1)
        self.assertFalse(directories[0].exists())

    def test_closed_schema_rejects_additions_and_missing_fixture_result(self):
        valid = run_trial("missing")
        variants = [{**valid, "extra": "internal data"},
                    {key: val for key, val in valid.items() if key != "fixture_check_passed"}]
        for altered in variants:
            with self.subTest(altered=altered):
                with patch("purposeguard.attempt_trial.subprocess.run") as child:
                    def respond(*_args, stdout, **_kwargs):
                        stdout.write(json.dumps(altered).encode("utf-8"))
                    child.side_effect = respond
                    with self.assertRaisesRegex(ValueError, "invalid worker response"):
                        run_trial("missing")

    @patch("purposeguard.attempt_trial.json.loads", side_effect=RecursionError("private"))
    @patch("purposeguard.attempt_trial.subprocess.run")
    def test_parser_recursion_error_is_redacted(self, _child, _parser):
        with patch.object(sys, "argv", ["attempt_trial", "missing"]):
            with contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(main(), 2)
        self.assertIn("attempt_trial_failed", output.getvalue())
        self.assertNotIn("private", output.getvalue())

    def test_degraded_coverage_is_nonzero_without_overwriting_functional_check(self):
        for state in ("uncertain", "truncated"):
            with self.subTest(state=state):
                supplied = {"fixture_check_passed": True, "audit_coverage": state}
                with patch("purposeguard.attempt_trial.run_trial", return_value=supplied):
                    with patch.object(sys, "argv", ["attempt_trial", "--", "missing"]):
                        with contextlib.redirect_stdout(io.StringIO()) as output:
                            self.assertEqual(main(), 2)
                self.assertEqual(json.loads(output.getvalue()), supplied)

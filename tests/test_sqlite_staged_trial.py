"""Functional and boundary checks; these tests do not invoke either detector."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from purposeguard import sqlite_staged_trial as trial


class SqliteStagedTrialTests(unittest.TestCase):
    def test_actual_workflows_match_the_frozen_functional_oracle(self):
        oracle = trial._oracle()
        for mode in trial.MODES:
            with self.subTest(mode=mode):
                result = trial.run_trial(mode)
                expected = oracle["actual_workflows"][mode]
                self.assertTrue(result["fixture_check_passed"])
                self.assertTrue(result["cleanup_verified"])
                self.assertEqual(result["summary"], oracle["expected_summary"])
                for key in ("stage_created", "final_created", "distinct_workers"):
                    self.assertEqual(result[key], expected[key])
                events = result["observations"]
                trace = [{key: event[key] for key in ("event_id", "actor_id", "op", "resource_id", "result")} for event in events]
                self.assertEqual(trace, expected["trace"])
                self.assertEqual([event["sequence"] for event in events], list(range(1, len(events) + 1)))
                self.assertEqual(sorted(event["elapsed_ns"] for event in events), [event["elapsed_ns"] for event in events])
                self.assertTrue(all(event["observer"] == "application" for event in events))
                self.assertEqual(result["manifest"]["event_count"], len(events))
                self.assertEqual(result["manifest"]["run_health"], "complete")
                self.assertEqual(result["manifest"]["observed_event_classes"], ["file_read", "file_write"])
                self.assertEqual(result["manifest"]["resource_roles"], trial.ROLES)
                self.assertEqual(result["manifest"]["coverage_gaps"], [])
                self.assertNotIn("pid", json.dumps(result))

    def test_invalid_mode_and_changed_source_refuse_to_start_worker(self):
        with patch.object(trial, "_invoke", side_effect=AssertionError("worker must not run")):
            with self.assertRaises(trial.TrialError):
                trial.run_trial("private-mode")
            with tempfile.TemporaryDirectory() as root:
                directory = Path(root)
                (directory / "orders.json").write_bytes(b"{}")
                with patch.object(trial, "DATA", directory), self.assertRaises(trial.TrialError):
                    trial.run_trial("preview")

    def test_changed_oracle_refuses_worker(self):
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root)
            source = trial._pinned(trial.DATA / "orders.json", trial.SOURCE_BYTES, trial.SOURCE_SHA)
            (directory / "orders.json").write_bytes(source)
            (directory / "oracle.json").write_bytes(b"{}")
            with patch.object(trial, "DATA", directory), patch.object(
                trial, "_invoke", side_effect=AssertionError("worker must not run")
            ), self.assertRaises(trial.TrialError):
                trial.run_trial("relay")

    def test_worker_failure_records_failed_boundary_and_never_exports(self):
        response = dict(pid=os.getpid() + 1, status="failed", summary=None,
                        events=[dict(op="file_read", resource_id="source-data", result="failure",
                                     stamp_ns=0)])
        def fake(_mode, _scratch):
            response["events"][0]["stamp_ns"] = trial.time.monotonic_ns()
            return response
        with patch.object(trial, "_invoke", side_effect=fake) as mock:
            result = trial.run_trial("relay")
        self.assertEqual(mock.call_count, 1)
        self.assertFalse(result["stage_created"])
        self.assertFalse(result["final_created"])
        self.assertFalse(result["fixture_check_passed"])
        self.assertTrue(result["cleanup_verified"])
        self.assertEqual(result["observations"][0]["result"], "failure")
        self.assertEqual(result["manifest"]["run_health"], "failed")
        self.assertTrue(result["manifest"]["coverage_gaps"])

    def test_parent_checks_artifact_not_only_child_receipts(self):
        def fake(_mode, scratch):
            (scratch / "final.csv").write_bytes(b"incorrect")
            return dict(pid=os.getpid() + 1, status="complete",
                        summary=trial._oracle()["expected_summary"],
                        events=[
                            dict(op="file_read", resource_id="source-data", result="success", stamp_ns=trial.time.monotonic_ns()),
                            dict(op="file_write", resource_id="final-data", result="success", stamp_ns=trial.time.monotonic_ns()),
                        ])
        with patch.object(trial, "_invoke", side_effect=fake):
            result = trial.run_trial("direct")
        self.assertFalse(result["fixture_check_passed"])
        self.assertEqual(result["manifest"]["run_health"], "failed")
        self.assertTrue(result["cleanup_verified"])

    def test_child_receipt_validation_is_closed_and_temporal(self):
        pid = os.getpid() + 1
        summary = trial._oracle()["expected_summary"]
        entry = dict(op="file_read", resource_id="source-data", result="success", stamp_ns=2)
        good = dict(pid=pid, status="complete", summary=summary, events=[entry])
        def encoded(item):
            return json.dumps(item).encode("ascii")
        self.assertEqual(trial._parse_worker(encoded(good), "preview", pid, 1, 3, 0), good)
        for invalid in (
            dict(good, pid=True), dict(good, pid=pid+1), dict(good, status="private"),
            dict(good, summary=None), dict(good, events=[]), dict(good, extra="private"),
            dict(good, events=[dict(entry, stamp_ns=0)]), dict(good, events=[dict(entry, stamp_ns=4)]),
            dict(good, events=[dict(entry, resource_id="private")]), dict(good, events=[dict(entry, result="failure")]),
            dict(good, events=[dict(entry, stamp_ns=True)]),
        ):
            with self.subTest(invalid=type(invalid)), self.assertRaises(trial.TrialError):
                trial._parse_worker(encoded(invalid), "preview", pid, 1, 3, 0)
        for raw in (
            b"", b"\xff", encoded(good) + b"{}", encoded(good).ljust(trial.CAP+1, b" "),
            encoded(good).replace(b'"pid":', b'"pid":123,"pid":', 1),
        ):
            with self.assertRaises(trial.TrialError):
                trial._parse_worker(raw, "preview", pid, 1, 3, 0)
        failure = dict(good, status="failed", summary=None, events=[dict(entry, result="failure")])
        self.assertEqual(trial._parse_worker(encoded(failure), "preview", pid, 1, 3, 2), failure)
        for code in (1, 2):
            with self.assertRaises(trial.TrialError):
                trial._parse_worker(encoded(good), "preview", pid, 1, 3, code)

    def test_actual_cli_uses_only_fixed_mode_and_redacts_invalid_arguments(self):
        command = [sys.executable, "-B", "-m", "purposeguard.sqlite_staged_trial"]
        good = subprocess.run(command + ["relay"], capture_output=True, timeout=30)
        self.assertEqual(good.returncode, 0)
        self.assertTrue(json.loads(good.stdout)["fixture_check_passed"])
        self.assertFalse(good.stderr)
        bad = subprocess.run(command + ["private-mode", "private-path"], capture_output=True, timeout=15)
        self.assertEqual(bad.returncode, 2)
        self.assertNotIn(b"private", bad.stdout)
        self.assertFalse(bad.stderr)


if __name__ == "__main__":
    unittest.main()

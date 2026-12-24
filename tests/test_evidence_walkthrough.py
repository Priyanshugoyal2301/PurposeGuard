import contextlib
import io
import json
import subprocess
import sys
import unittest
from unittest.mock import patch

from purposeguard import evidence_walkthrough as demo


class EvidenceWalkthroughTests(unittest.TestCase):
    def test_only_one_measured_execution_and_scoped_witnesses(self):
        with patch.object(demo, "run_trial", wraps=demo.run_trial) as run:
            result = demo.build_walkthrough()
            run.assert_called_once_with(demo.DATA / demo.PINS["image"][0], "export", demo.PINS["image"][1])
        self.assertEqual(result["format_version"], "1")
        self.assertEqual(result["source_run_id"], "image-export")
        self.assertEqual(result["observations"], [
            {"event_id": "e1", "op": "file_read", "resource_id": "image-input", "result": "success"},
            {"event_id": "e2", "op": "file_write", "resource_id": "image-catalog", "result": "success"},
        ])
        expected = (
            ("recorded_export", "allow", "complete", ["e1", "e2"], "conforms_on_observed_trace", "observed", ["e2"]),
            ("deny_same_trace", "deny", "complete", ["e1", "e2"], "violation", "observed", ["e2"]),
            ("missing_write", "allow", "partial", ["e1"], "inconclusive", "insufficient", []),
        )
        self.assertEqual(len(result["views"]), len(expected))
        for row, answer in zip(result["views"], expected):
            with self.subTest(view=row["id"]):
                finding = row["finding"]
                self.assertEqual(finding["rule_id"], "write_output")
                self.assertEqual((row["id"], row["write_policy"], row["run_health"], row["visible_event_ids"],
                                  finding["verdict"], finding["evidence_kind"], finding["event_ids"]), answer)
                self.assertTrue(set(finding["event_ids"]) <= set(row["visible_event_ids"]))
        self.assertIn("Unobserved event class: file_write.", result["views"][2]["coverage_gaps"])

    def test_cli_output_is_repeatable_and_excludes_timings(self):
        cmd = [sys.executable, "-B", "-m", "purposeguard.evidence_walkthrough"]
        first = subprocess.check_output(cmd)
        self.assertEqual(first, subprocess.check_output(cmd))
        self.assertNotIn("elapsed_ns", json.loads(first)["observations"][0])

    def test_invalid_argument_is_redacted_and_does_not_run(self):
        with patch.object(demo, "run_trial") as run, contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(demo.main(["private/path"]), 2)
        self.assertNotIn("private/path", err.getvalue())
        run.assert_not_called()

    def test_failed_source_emits_no_report_or_replays(self):
        failed = {"manifest": {"run_health": "failed"}, "fixture_check_passed": False}
        with patch.object(demo, "run_trial", return_value=failed), patch.object(demo, "_replay_reviewed") as replay:
            with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(demo.main([]), 2)
            self.assertEqual(out.getvalue(), "")
            replay.assert_not_called()

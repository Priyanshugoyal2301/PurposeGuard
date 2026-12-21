import contextlib
import io
import json
import subprocess
import sys
import unittest

from unittest.mock import patch

from purposeguard.document_trial import main, run_trial
from purposeguard.replay import InputError


class DocumentTrialTests(unittest.TestCase):
    def test_preview_reads_original_samples_and_creates_no_output(self):
        result = run_trial("preview")
        self.assertFalse(result["output_created"])
        self.assertTrue(result["fixture_check_passed"])
        self.assertEqual(result["report"]["run_health"], "complete")
        self.assertEqual([e["op"] for e in result["observations"]], ["file_read"] * 2)

    def test_export_entry_point_writes_and_verifies_manifest(self):
        command = [sys.executable, "-B", "-m", "purposeguard.document_trial", "--workflow", "export"]
        result = json.loads(subprocess.check_output(command))
        self.assertTrue(result["output_created"])
        self.assertTrue(result["fixture_check_passed"])
        self.assertEqual(result["report"]["run_health"], "complete")
        self.assertEqual(result["summary"]["documents"], [
            {"id": "garden", "lines": 2, "words": 6},
            {"id": "reading", "lines": 3, "words": 9},
        ])
        self.assertEqual([e["op"] for e in result["observations"]],
                         ["file_read", "file_read", "file_write"])
        self.assertTrue(all(e["observer"] == "application" for e in result["observations"]))
        self.assertNotIn("Radishes", json.dumps(result))

    def test_entry_point_redacts_setup_and_replay_errors(self):
        failures = (
            ("tempfile.TemporaryDirectory", OSError("private directory detail")),
            ("replay", InputError("private replay detail")),
        )
        for dependency, failure in failures:
            with self.subTest(dependency=dependency):
                with patch("purposeguard.document_trial." + dependency, side_effect=failure):
                    with patch.object(sys, "argv", ["document_trial", "--workflow", "preview"]):
                        with contextlib.redirect_stdout(io.StringIO()) as output:
                            self.assertEqual(main(), 2)
                        self.assertEqual(json.loads(output.getvalue()), {
                            "error": {"code": "document_trial_failed",
                                      "message": "The local document trial could not complete."}
                        })

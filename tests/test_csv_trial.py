"""End-to-end workload and trace assertions; fixture input is intentionally generated."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from purposeguard.csv_trial import run_trial

ROOT = Path(__file__).resolve().parents[1]


class CSVTrialTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.input = Path(tmp.name) / "sample.csv"
        self.input.write_text('1,"café, tea"\n2,plain\n3,other\n', encoding="utf-8")

    def trial(self, workflow):
        process = subprocess.run(
            [sys.executable, "-B", "-m", "purposeguard.csv_trial",
             "--input", str(self.input), "--workflow", workflow],
            cwd=ROOT, capture_output=True, timeout=20,
        )
        self.assertTrue(process.stdout, process.stderr)
        return process.returncode, json.loads(process.stdout)

    def test_preview_and_export_actually_process_rows(self):
        for workflow, write in (("preview", False), ("export", True)):
            with self.subTest(workflow=workflow):
                status, output = self.trial(workflow)
                self.assertEqual(status, 0)
                self.assertEqual(output["summary"], {"records": 3, "field_counts": [2]})
                self.assertEqual(output["output_verified"], write)
                self.assertEqual(output["output_created"], write)
                events = output["observations"]
                self.assertEqual([(e["op"], e["result"]) for e in events],
                                 [("file_read", "success")] + ([("file_write", "success")] if write else []))
                index = {e["event_id"] for e in events}
                findings = output["report"]["findings"]
                self.assertTrue(all(set(row["event_ids"]) <= index for row in findings))
                verdict = next(row["verdict"] for row in findings if row["rule_id"] != "read_input")
                self.assertEqual(verdict, "conforms_on_observed_trace" if write else "inconclusive")
                self.assertNotIn("café", json.dumps(output, ensure_ascii=False))
                self.assertNotIn("sample.csv", json.dumps(output))

    def test_parse_failure_has_no_successful_export(self):
        self.input.write_bytes(b'1,"unterminated')
        status, output = self.trial("export")
        self.assertEqual(status, 2)
        self.assertFalse(output["output_created"])
        self.assertEqual(output["observations"][0]["result"], "success")
        self.assertEqual(output["report"]["run_health"], "failed")
        self.assertTrue(all(r["verdict"] == "inconclusive" for r in output["report"]["findings"]))

    def test_missing_input_does_not_create_output(self):
        self.input.unlink()
        status, output = self.trial("export")
        self.assertEqual(status, 2)
        self.assertIsNone(output["summary"])
        self.assertFalse(output["output_created"])
        self.assertEqual(output["report"]["run_health"], "failed")
        self.assertEqual([(e["op"], e["result"]) for e in output["observations"]],
                         [("file_read", "failure")])
        self.assertTrue(all(r["verdict"] == "inconclusive" for r in output["report"]["findings"]))

    def test_over_limit_input_is_read_but_not_exported(self):
        self.input.write_bytes(b"x" * (256 * 1024 + 1))
        status, output = self.trial("export")
        self.assertEqual(status, 2)
        self.assertFalse(output["output_created"])
        self.assertEqual(output["report"]["run_health"], "failed")
        self.assertEqual([(e["op"], e["result"]) for e in output["observations"]],
                         [("file_read", "success")])

    def test_output_readback_failure_is_inconclusive_without_path(self):
        with patch.object(Path, "read_text", side_effect=OSError("test-private-path")):
            output = run_trial(self.input, "export")
        self.assertEqual(output["report"]["run_health"], "failed")
        self.assertFalse(output["output_verified"])
        self.assertNotIn("test-private-path", json.dumps(output))
        self.assertTrue(all(row["verdict"] == "inconclusive" for row in output["report"]["findings"]))

    def test_matrix_input_failure_does_not_echo_path(self):
        folder = self.input.parent / "test-private-path"
        proc = subprocess.run([sys.executable, "-B", "-m", "purposeguard.csv_matrix",
                               "--data-dir", str(folder)], cwd=ROOT, capture_output=True, timeout=20)
        self.assertEqual(proc.returncode, 2)
        self.assertNotIn(b"test-private-path", proc.stderr)
        self.assertNotIn(b"Traceback", proc.stderr)

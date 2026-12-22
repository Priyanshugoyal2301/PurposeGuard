"""Functional checks for the reviewed frozen-archive trial."""
from contextlib import nullcontext
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from purposeguard.archive_trial import PIN, run_trial


EXPECTED = {
    "count": 2,
    "entries": [{"name": "alpha.txt", "size": 4}, {"name": "beta.txt", "size": 5}],
    "total_bytes": 9,
}


class ArchiveTrialTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.folder = Path(temporary.name)
        self.source = self.folder / "fixture.zip"
        with zipfile.ZipFile(self.source, "x") as archive:
            for name, body in (("beta.txt", b"owl!\n"), ("alpha.txt", b"cat\n")):
                entry = zipfile.ZipInfo(name, (2020, 1, 1, 0, 0, 0))
                entry.create_system = 3
                entry.external_attr = 0x81A40000
                archive.writestr(entry, body)
        self.assertEqual(hashlib.sha256(self.source.read_bytes()).hexdigest(), PIN)

    def cli(self, workflow, pin=PIN):
        proc = subprocess.run(
            [sys.executable, "-B", "-m", "purposeguard.archive_trial", "--input", str(self.source),
             "--workflow", workflow, "--sha256", pin], capture_output=True, text=True, timeout=15,
        )
        return proc.returncode, json.loads(proc.stdout)

    def test_actual_cli_preview_and_export(self):
        for workflow, writes in (("preview", False), ("export", True)):
            with self.subTest(workflow=workflow):
                status, result = self.cli(workflow)
                self.assertEqual(status, 0)
                self.assertEqual(result["summary"], EXPECTED)
                self.assertIs(result["output_created"], writes)
                self.assertTrue(result["fixture_check_passed"])
                self.assertEqual(result["manifest"]["run_health"], "complete")
                observations = result["observations"]
                self.assertEqual(result["manifest"]["event_count"], len(observations))
                self.assertEqual([(e["op"], e["result"]) for e in observations],
                                 [("file_read", "success")] + ([("file_write", "success")] if writes else []))
                rows = {f["rule_id"]: f for f in result["report"]["findings"]}
                key = "export_output" if writes else "preview_no_output"
                self.assertEqual(rows[key]["verdict"],
                                 "conforms_on_observed_trace" if writes else "inconclusive")
                self.assertEqual(rows[key]["event_ids"], ["e2"] if writes else [])
                self.assertNotIn(self.source.name, json.dumps(result))

    def test_kept_artifact_is_metadata_only_and_no_member_api_is_used(self):
        with tempfile.TemporaryDirectory() as temp:
            blocked = AssertionError("Inventory must never access member content")
            with patch("purposeguard.archive_trial.tempfile.TemporaryDirectory",
                       return_value=nullcontext(temp)), patch.object(
                           zipfile.ZipFile, "open", side_effect=blocked), patch.object(
                           zipfile.ZipFile, "read", side_effect=blocked), patch.object(
                           zipfile.ZipFile, "extract", side_effect=blocked), patch.object(
                           zipfile.ZipFile, "extractall", side_effect=blocked):
                result = run_trial(self.source, "export", PIN)
            self.assertTrue(result["fixture_check_passed"])
            folder = Path(temp)
            self.assertEqual(json.loads((folder / "archive-inventory.json").read_text()), EXPECTED)
            self.assertEqual({p.name for p in folder.iterdir()},
                             {"archive-inventory.json", "manifest.json", "events.jsonl"})

    def test_changed_bytes_are_rejected_before_zip_parsing(self):
        self.source.write_bytes(b"benign changed fixture")
        with patch.object(zipfile, "ZipFile", side_effect=AssertionError("parser called")):
            result = run_trial(self.source, "export", PIN)
        self.assertFalse(result["output_created"])
        self.assertFalse(result["fixture_check_passed"])
        self.assertEqual(result["manifest"]["run_health"], "failed")
        self.assertIsNone(result["summary"])
        self.assertEqual([e["op"] for e in result["observations"]], ["file_read"])
        self.assertTrue(all(f["verdict"] == "inconclusive" for f in result["report"]["findings"]))
        status, report = self.cli("export", "0" * 64)
        self.assertEqual(status, 2)
        self.assertEqual(report["error"]["code"], "archive_trial_failed")

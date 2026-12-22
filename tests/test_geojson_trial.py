import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from purposeguard.geojson_trial import run_trial


class GeoJSONTrialTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "test-projection.json"
        self.raw = b'{"type": "Feature", "id": "official19600522191120_30", "properties": {"mag": 9.5}}\n'
        self.path.write_bytes(self.raw)
        self.digest = hashlib.sha256(self.raw).hexdigest()

    def test_preview(self):
        result = run_trial(self.path, "preview", self.digest)
        self.assertTrue(result["fixture_check_passed"])
        self.assertFalse(result["output_created"])
        self.assertEqual(result["report"]["run_health"], "complete")
        self.assertEqual([e["op"] for e in result["observations"]], ["file_read"])
        self.assertNotIn(str(self.path), json.dumps(result))

    def test_export_cli(self):
        raw = subprocess.check_output([
            sys.executable, "-B", "-m", "purposeguard.geojson_trial", "--workflow", "export",
            "--input", str(self.path), "--sha256", self.digest,
        ])
        result = json.loads(raw)
        self.assertTrue(result["output_created"])
        self.assertTrue(result["fixture_check_passed"])
        self.assertEqual(result["summary"], {
            "event_id": "official19600522191120_30", "magnitude": 9.5,
        })
        self.assertEqual([e["op"] for e in result["observations"]], ["file_read", "file_write"])

    def test_mismatched_snapshot_is_failed_and_never_written(self):
        result = run_trial(self.path, "export", "0" * 64)
        self.assertEqual(result["report"]["run_health"], "failed")
        self.assertIsNone(result["summary"])
        self.assertFalse(result["output_created"])
        self.assertEqual([e["op"] for e in result["observations"]], ["file_read"])

    def test_digest_format_failure_is_redacted(self):
        run = subprocess.run([
            sys.executable, "-B", "-m", "purposeguard.geojson_trial", "--workflow", "export",
            "--input", str(self.path), "--sha256", "invalid private detail",
        ], capture_output=True, check=False)
        self.assertEqual(run.returncode, 2)
        self.assertEqual(json.loads(run.stdout)["error"]["code"], "geojson_trial_failed")
        self.assertNotIn(b"private", run.stdout + run.stderr)

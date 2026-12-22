import hashlib
import json
from pathlib import Path
import tempfile
import subprocess
import sys
import unittest
from unittest.mock import patch

from purposeguard.image_catalog_trial import run_trial


class ImageCatalogTrialTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.source = Path(folder.name) / "test.pgm"
        raw = b"P5\n3 2\n255\n" + bytes(6)
        self.source.write_bytes(raw)
        self.digest = hashlib.sha256(raw).hexdigest()

    def test_preview_has_one_read_and_no_output(self):
        result = run_trial(self.source, "preview", self.digest)
        self.assertTrue(result["fixture_check_passed"])
        self.assertFalse(result["output_created"])
        self.assertEqual([e["op"] for e in result["observations"]], ["file_read"])

    def test_export_entry_point_and_fixed_dimensions(self):
        result = json.loads(subprocess.check_output([
            sys.executable, "-m", "purposeguard.image_catalog_trial", "--workflow", "export",
            "--input", str(self.source), "--sha256", self.digest,
        ]))
        self.assertTrue(result["fixture_check_passed"])
        self.assertTrue(result["output_created"])
        self.assertEqual(result["report"]["run_health"], "complete")
        self.assertEqual(result["summary"], {"format": "P5", "height": 2, "maxval": 255, "width": 3})
        self.assertEqual([e["op"] for e in result["observations"]], ["file_read", "file_write"])
        self.assertEqual(result["manifest"]["event_count"], 2)
        self.assertTrue(all(e["observer"] == "application" for e in result["observations"]))

    @patch("purposeguard.image_catalog_trial.HEADER")
    def test_unrecognized_header_never_exports(self, header):
        header.match.return_value = None
        result = run_trial(self.source, "export", self.digest)
        self.assertFalse(result["fixture_check_passed"])
        self.assertFalse(result["output_created"])
        self.assertEqual(result["report"]["run_health"], "failed")

"""Exercise the supported unified receipt command on reviewed local fixtures."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "fixtures" / "synthetic"
BASE = [sys.executable, "-B", "-m", "purposeguard", "receipt"]


class UnifiedReceiptTests(unittest.TestCase):
    def run_cli(self, contract, manifest, trace, *extra):
        return subprocess.run(BASE + ["--contract", str(contract), "--manifest", str(manifest),
                                      "--trace", str(trace), *extra], cwd=ROOT,
                              capture_output=True, timeout=20)

    def test_actual_cli_create_check_and_policy_mismatch(self):
        contract = FIXTURES / "contracts" / "preview.json"
        manifest = FIXTURES / "manifests" / "preview.json"
        trace = FIXTURES / "traces" / "shared.jsonl"
        with tempfile.TemporaryDirectory() as folder:
            receipt = Path(folder) / "receipt.json"
            result = self.run_cli(contract, manifest, trace, "--out", str(receipt))
            self.assertEqual(result.returncode, 0)
            raw = receipt.read_bytes()
            self.assertEqual(result.stdout, b"")
            data = json.loads(raw)
            self.assertEqual(data["inputs_sha256"], {k: hashlib.sha256(p.read_bytes()).hexdigest()
                for k, p in (("contract", contract), ("manifest", manifest), ("trace", trace))})
            self.assertEqual(data["report_sha256"],
                             "155cbbd629913a3fa2454c1afdb1a01ad1ba6ed45eeafed5343e082961e43aa6")
            self.assertEqual(data["verdict_counts"], {"conforms_on_observed_trace": 1,
                                                       "violation": 1, "inconclusive": 0})
            self.assertIs(data["source_authenticated"], False)
            self.assertIs(data["safety_certified"], False)
            checked = self.run_cli(contract, manifest, trace, "--check", str(receipt))
            self.assertEqual(checked.returncode, 0)
            self.assertEqual(checked.stdout.rstrip(), b"receipt matches")
            checked = self.run_cli(FIXTURES / "contracts" / "export.json",
                                   FIXTURES / "manifests" / "export.json", trace,
                                   "--check", str(receipt))
            self.assertEqual(checked.returncode, 1)
            self.assertEqual(checked.stdout, b"")
            overwrite = self.run_cli(contract, manifest, trace, "--out", str(receipt))
            self.assertEqual(overwrite.returncode, 2)
            self.assertEqual(receipt.read_bytes(), raw)

    def test_unified_invalid_selectors_are_redacted(self):
        args = BASE + ["--contract", "private-marker", "--contract", "other-marker"]
        result = subprocess.run(args, cwd=ROOT, capture_output=True, timeout=20)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, b"")
        self.assertNotIn(b"private-marker", result.stderr)
        self.assertNotIn(b"other-marker", result.stderr)

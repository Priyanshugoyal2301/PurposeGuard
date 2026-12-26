"""Regression tests use a separate tiny development schema, not the frozen primary cases."""
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from purposeguard import schema_validation_trial as trial


class SchemaValidationTrialTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(TemporaryDirectory()))
        blobs = {"schema.json": b'{"type":"integer","minimum":2}\n',
                 "valid.json": b"3\n", "invalid.json": b"1\n"}
        # Independent exact artifact bytes for this test-only pair.
        self.bodies = {"valid": b'{"error_count":0,"keywords":[],"valid":true}\n',
                       "invalid": b'{"error_count":1,"keywords":["minimum"],"valid":false}\n'}
        cases = {k: {"export_ascii": body.decode("ascii"), "preview_files_created": 0,
                     "export_files_created": 1} for k, body in self.bodies.items()}
        blobs["oracle.json"] = json.dumps({"cases": cases}).encode("ascii")
        for name, raw in blobs.items():
            (self.root / name).write_bytes(raw)
        self.stack.enter_context(patch.object(trial, "DATA", self.root))
        self.stack.enter_context(patch.object(trial, "PINS", {
            k: (len(v), sha256(v).hexdigest()) for k, v in blobs.items()}))

    def test_preview_and_export_on_separate_development_inputs(self):
        for variant, body in self.bodies.items():
            for mode in ("preview", "export"):
                with self.subTest(variant=variant, mode=mode):
                    out = trial.run_trial(variant, mode)
                    self.assertEqual(out["summary"], json.loads(body))
                    self.assertEqual(out["manifest"]["run_health"], "complete")
                    events = out["observations"]
                    self.assertEqual([(e["event_id"], e["resource_id"], e["op"]) for e in events],
                                     [("e1", "schema", "file_read"), ("e2", "instance", "file_read")] +
                                     ([("e3", "report", "file_write")] if mode == "export" else []))
                    self.assertEqual(out["manifest"]["event_count"], len(events))
                    self.assertEqual(out["checks"]["files_created"], int(mode == "export"))
                    self.assertEqual(out["checks"]["output_sha256"],
                                     sha256(body).hexdigest() if mode == "export" else None)
                    for name, pair in out["comparisons"].items():
                        verdict, ids = ("inconclusive", []) if mode == "preview" else (
                            "violation" if name == "counterfactual_deny_replay" else "conforms_on_observed_trace",
                            ["e3"])
                        for method in ("P", "B2"):
                            findings = {f["rule_id"]: (f["verdict"], f["event_ids"]) for f in pair[method]}
                            self.assertEqual(findings, {"schema_read": ("conforms_on_observed_trace", ["e1"]),
                                                       "instance_read": ("conforms_on_observed_trace", ["e2"]),
                                                       "report_write": (verdict, ids)})
                    self.assertEqual("counterfactual_deny_replay" in out["comparisons"], mode == "export")

    def test_cli_success_with_separate_domain_invalid_example(self):
        stdout, stderr = StringIO(), StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            self.assertEqual(trial.main(["invalid", "export"]), 0)
        self.assertFalse(json.loads(stdout.getvalue())["summary"]["valid"])
        self.assertEqual(stderr.getvalue(), "")

    def test_fixed_help_does_not_run_workload(self):
        with patch.object(trial, "run_trial") as work, redirect_stdout(StringIO()) as stdout:
            self.assertEqual(trial.main(["--help"]), 0)
            self.assertEqual(trial.main(["-h"]), 0)
        self.assertEqual(stdout.getvalue().count("usage:"), 2)
        work.assert_not_called()

    def test_actual_unexpected_keyword_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "unexpected fixed error"):
            trial._validate_record({"type": "integer"}, "dev-not-an-integer")

    def test_wrong_selector_never_reads_or_runs(self):
        with patch.object(trial, "version", side_effect=AssertionError) as installed:
            for args in ([], ["valid"], ["../secret", "export"], ["valid", "export", "extra"], ["valid", 0],
                         ["--help", "export"], ["valid", "--help"]):
                stdout, stderr = StringIO(), StringIO()
                with self.subTest(args=args), redirect_stdout(stdout), redirect_stderr(stderr):
                    self.assertEqual(trial.main(args), 2)
                    self.assertEqual(stdout.getvalue(), "")
                    self.assertEqual(stderr.getvalue(), "purposeguard: fixed schema validation trial failed\n")
            installed.assert_not_called()

    def test_version_failure_precedes_work(self):
        with patch.object(trial, "version", return_value="0.0"), patch.object(trial, "_measure") as work:
            with self.assertRaisesRegex(ValueError, "dependency pin"):
                trial.run_trial("valid", "export")
            work.assert_not_called()

    def test_corrupted_schema_does_not_reach_parser_or_predictor(self):
        (self.root / "schema.json").write_bytes(b'{"$ref":"untrusted"}')
        with patch.object(trial, "_validate_record") as validator, patch.object(trial, "_compare") as compare:
            with self.assertRaisesRegex(ValueError, "pin mismatch"):
                trial.run_trial("valid", "preview")
            validator.assert_not_called()
            compare.assert_not_called()

    def test_oracle_is_read_after_prediction(self):
        keys = []
        real_pinned = trial._pinned

        def pinned(name):
            keys.append(name)
            return real_pinned(name)

        def compare(*args):
            keys.append("predict")
            return {}

        with patch.object(trial, "_pinned", side_effect=pinned), patch.object(trial, "_compare", side_effect=compare):
            trial.run_trial("invalid", "export")
        self.assertEqual(keys, ["schema.json", "invalid.json", "schema.json", "invalid.json",
                                "predict", "predict", "oracle.json"])

    def test_artifact_bytes_rechecked_not_inferred_from_summary(self):
        # Corrupt only supervisor readback, not the result used by the writer.
        read_regular = trial.read_regular

        def read(path, cap):
            return b"wrong\n" if path.name == "report.json" else read_regular(path, cap)

        with patch.object(trial, "read_regular", side_effect=read):
            with self.assertRaisesRegex(ValueError, "functional oracle mismatch"):
                trial.run_trial("invalid", "export")

    def test_unexpected_validator_keyword_fails_without_details(self):
        stdout, stderr = StringIO(), StringIO()
        with patch.object(trial, "_validate_record", side_effect=ValueError("private-content")), \
                redirect_stdout(stdout), redirect_stderr(stderr):
            self.assertEqual(trial.main(["valid", "export"]), 2)
        self.assertEqual(stdout.getvalue(), "")
        self.assertNotIn("private", stderr.getvalue())

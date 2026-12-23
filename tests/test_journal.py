"""Functional and negative controls for the preregistered offline journal experiment."""
import copy
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from purposeguard import journal_benchmark as bench
from purposeguard import journal_trial as trial


class JournalTests(unittest.TestCase):
    def test_actual_execution_reads_distinct_checklists_and_verifies_same_bytes(self):
        runs = [trial.run_trial(v) for v in ("primary", "alternate")]
        self.assertNotEqual(*(r["checks"]["consumed_reference_sha256"] for r in runs))
        for r in runs:
            self.assertEqual([(e["event_id"], e["op"], e["resource_id"]) for e in r["events"]], [
                ("e1", "file_write", "journal"), ("e2", "file_read", "reference"),
                ("e3", "file_write", "journal"), ("e4", "file_read", "journal")])
            self.assertEqual(r["checks"]["journal_sha256"], sha256(b"PG JOURNAL 1\nEND OK\n").hexdigest())
            self.assertTrue(r["checks"]["exact_bytes_verified"] and r["checks"]["cleanup_verified"])

    def test_rejects_unknown_variant_missing_oversize_and_changed_reference(self):
        with TemporaryDirectory() as folder, patch.object(trial, "DATA", Path(folder)):
            with self.assertRaises(ValueError):
                trial.run_trial("../other")
            with self.assertRaises(FileNotFoundError):
                trial.run_trial("primary")
            for data in (b"X" * 257, b"ITEM:CEDAR\n"):
                (Path(folder) / "primary.txt").write_bytes(data)
                with self.assertRaises(ValueError):
                    trial.run_trial("primary")

    def test_non_regular_fixture_and_oracle_are_rejected_before_read(self):
        with TemporaryDirectory() as folder, patch.object(trial, "DATA", Path(folder)), patch.object(bench, "DATA", Path(folder)):
            (Path(folder) / "primary.txt").mkdir()
            (Path(folder) / "oracle.json").mkdir()
            with self.assertRaisesRegex(ValueError, "regular fixture"):
                trial.run_trial("primary")
            with self.assertRaisesRegex(ValueError, "regular fixture"):
                bench._load_oracle()

    def test_trial_fails_closed_and_cleans_up_after_failed_append(self):
        with TemporaryDirectory() as parent:
            real_write = trial._write
            def fail_append(path, mode, data):
                if mode == "ab":
                    raise OSError("simulated local write failure")
                real_write(path, mode, data)
            with patch.object(trial, "_write", fail_append), patch.object(
                trial, "TemporaryDirectory", side_effect=lambda **kw: TemporaryDirectory(dir=parent, **kw)
            ):
                with self.assertRaises(OSError):
                    trial.run_trial("primary")
                self.assertEqual(list(Path(parent).iterdir()), [])

    def test_workflow_does_not_mark_failed_operation_as_completed(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            recorded = []
            with self.assertRaises(FileNotFoundError):
                trial._workflow(root/"missing", root/"new", lambda *args: recorded.append(args))
            self.assertEqual(recorded, [("file_write", "journal")])
            self.assertEqual((root/"new").read_bytes(), b"PG JOURNAL 1\n")

    def test_supervisor_rejects_wrong_journal_bytes(self):
        with patch.object(trial, "TRAILER", b"OTHER\n"):
            with self.assertRaisesRegex(ValueError, "byte check"):
                trial.run_trial("alternate")

    def test_mask_retains_ids_sequence_coverage_and_does_not_change_original(self):
        run = trial.run_trial("primary")
        source = copy.deepcopy(run["events"])
        c, m, events = bench.project(run["events"], run["run_id"], "partial", "deny")
        self.assertEqual(events, [source[0], source[2]])
        self.assertEqual(run["events"], source)
        self.assertEqual(m["observed_event_classes"], ["file_write"])
        self.assertEqual(m["run_health"], "partial")
        self.assertTrue(m["coverage_gaps"])
        self.assertEqual(c["direct_rules"][1]["effect"], "deny")
        with self.assertRaises(ValueError):
            bench.project(source[:2], run["run_id"], "partial", "allow")

    def test_predictions_precede_oracle_and_receive_only_projected_inputs(self):
        order = []
        real_predict, real_oracle = bench.predict_pair, bench._load_oracle
        def check_inputs(c, m, events):
            order.append("predict")
            self.assertEqual(set(m), {"schema_version", "workflow_id", "run_id", "run_health",
                                      "coverage_gaps", "observed_event_classes", "resource_roles", "event_count"})
            for e in events:
                self.assertEqual(set(e), {"schema_version", "run_id", "event_id", "sequence", "elapsed_ns",
                                          "actor_id", "op", "resource_id", "result", "observer"})
            for excluded in ("expected_journal_ascii", "checks", "oracle", "input_sha256", "ITEM:", "END OK"):
                self.assertNotIn(excluded, json.dumps([c, m, events]))
            return real_predict(c, m, events)
        def checked_oracle():
            order.append("score")
            return real_oracle()
        with patch.object(bench, "predict_pair", check_inputs), patch.object(bench, "_load_oracle", checked_oracle):
            result = bench.evaluate()
        self.assertEqual(order, ["predict"] * 5 + ["score"])
        self.assertFalse(result["failures"])

    def test_strict_scorer_rejects_reordered_witness_and_byte_flow_overclaim(self):
        run = trial.run_trial("primary")
        c, m, es = bench.project(run["events"], run["run_id"], "complete", "deny")
        p, _ = bench.predict_pair(c, m, es)
        expected = bench._load_oracle()["cells"]["primary-complete-deny"]
        for change in ({"event_ids": ["e2", "e1"]}, {"limitation": "Proves exact transfer."},
                       {"evidence_kind": "observed"}):
            changed = [dict(f, **change) if f["rule_id"] == "reference_to_journal" else f for f in p]
            self.assertFalse(bench.score(changed, expected)["reference_to_journal"]["verdict_and_support"])
        with self.assertRaises(ValueError):
            bench.score(p[1:] + [p[-1]], expected)

    def test_changed_oracle_is_not_scored(self):
        with TemporaryDirectory() as folder, patch.object(bench, "DATA", Path(folder)):
            (Path(folder) / "oracle.json").write_bytes(b"{}")
            with self.assertRaisesRegex(ValueError, "oracle mismatch"):
                bench._load_oracle()

    def test_cli_and_replay_views(self):
        cmd = [sys.executable, "-B", "-m", "purposeguard.journal_benchmark"]
        result = subprocess.run(cmd, capture_output=True, check=True, timeout=30)
        self.assertFalse(result.stderr)
        output = json.loads(result.stdout)
        self.assertEqual((output["actual_executions"], output["replay_only_views"]), (2, 3))
        self.assertFalse(output["exact_byte_dependency_scored"])
        self.assertFalse(output["failures"])
        self.assertEqual(set(output["cases"]), {"-".join(view) for view in bench.VIEWS})
        for method in ("P", "B2"):
            self.assertEqual(output["methods"][method], {"correct_verdicts": 25, "correct_verdict_and_support": 25, "total": 25})
            direct = {f["rule_id"]: f for f in output["cases"]["primary-partial-deny"][method]}
            self.assertEqual(direct["journal_write"]["event_ids"], ["e1", "e3"])
            self.assertEqual(direct["reference_to_journal"]["verdict"], "inconclusive")
        bad = subprocess.run(cmd + ["unwanted-local-path"], capture_output=True, timeout=15)
        self.assertEqual(bad.returncode, 2)
        self.assertNotIn(b"unwanted", bad.stdout + bad.stderr)


if __name__ == "__main__":
    unittest.main()

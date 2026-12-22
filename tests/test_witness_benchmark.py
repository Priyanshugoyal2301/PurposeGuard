"""Frozen corpus and evidence checks, deliberately without timing assertions."""
import json
import subprocess
import sys
import unittest
from unittest.mock import patch

from purposeguard import witness_benchmark as bench


class WitnessBenchmarkTests(unittest.TestCase):
    def test_frozen_cases_actual_replay_and_both_kernels(self):
        with patch.object(bench, "_timing", side_effect=AssertionError("unexpected timing")):
            output = bench.evaluate(score_only=True)
        self.assertFalse(output["timed"])
        self.assertEqual(output["failures"], [])
        rows = {row["case"]: row for row in output["cases"]}
        self.assertEqual(set(rows), {"same-allow", "multiple-deny", "split-actor", "reversed",
                                     "failed-read", "wrong-role", "partial-deny", "partial-allow",
                                     "failed-health", "stress-no-pair"})
        self.assertTrue(all("timing" not in row for row in rows.values()))
        self.assertTrue(all(row["actual_replay_matches_oracle"] for row in rows.values()))
        self.assertEqual(rows["stress-no-pair"]["event_count"], 64)
        multiple = rows["multiple-deny"]
        self.assertFalse(multiple["raw_pair_tie"])
        self.assertEqual(multiple["methods"]["P"]["kernel_pair"], ("e2", "e3"))
        self.assertEqual(multiple["methods"]["B2"]["kernel_pair"], ("e1", "e4"))
        self.assertTrue(all(m["finding_matches_oracle"] for m in multiple["methods"].values()))
        for case in ("partial-allow", "failed-health"):
            for method in rows[case]["methods"].values():
                self.assertEqual(method["kernel_pair"], ("e1", "e2"))
                self.assertEqual(method["finding"]["evidence_kind"], "insufficient")
                self.assertEqual(method["finding"]["event_ids"], [])
        partial = rows["partial-deny"]["actual_replay"]
        self.assertEqual(partial["verdict"], "violation")
        self.assertEqual(partial["evidence_kind"], "possible_dependency")
        self.assertEqual(partial["event_ids"], ["e1", "e2"])

    def test_oracle_disagreements_are_not_discarded(self):
        with patch.object(bench, "pairwise_witness", return_value=("e99", "e100")):
            output = bench.evaluate(score_only=True)
        self.assertEqual(len(output["cases"]), 10)
        self.assertEqual(len(output["failures"]), 10)
        self.assertTrue(all(row["actual_replay_matches_oracle"] for row in output["cases"]))
        self.assertTrue(all(not row["methods"]["B2"]["kernel_matches_oracle"] for row in output["cases"]))

    def test_actual_score_only_cli(self):
        process = subprocess.run([sys.executable, "-B", "-m", "purposeguard.witness_benchmark", "--score-only"],
                                 capture_output=True, text=True, timeout=20)
        self.assertEqual(process.returncode, 0, process.stderr)
        output = json.loads(process.stdout)
        self.assertEqual(output["failures"], [])
        self.assertFalse(output["timed"])
        self.assertEqual(len(output["cases"]), 10)

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from purposeguard.grouped_benchmark import DATA, evaluate


class GroupedBenchmarkTest(unittest.TestCase):
    def test_grouped_scoring_uses_both_endpoints(self):
        result = evaluate()
        self.assertEqual(set(result["counts"]), {"manifest", "report"})
        self.assertEqual(len(result["cases"]), 6)
        for row in result["cases"]:
            self.assertEqual(row["B2"], row["expected"])
            self.assertEqual(row["P"], row["expected"])
        for methods in result["counts"].values():
            for endpoints in methods.values():
                for matrix in endpoints.values():
                    self.assertEqual(sum(matrix[key][key] for key in matrix), 3)

    def test_v2_scores_distinct_endpoints_under_the_declared_split(self):
        result = evaluate(DATA.parent / "grouped-v2", require_split=True)
        self.assertEqual(len(result["cases"]), 4)
        divergent = set()
        for row in result["cases"]:
            self.assertEqual(row["B2"], row["expected"])
            self.assertEqual(row["P"], row["expected"])
            if row["expected"][0] != row["expected"][1]:
                divergent.add(row["case"])
        self.assertEqual(divergent, {"manifest.separate", "report.prepare"})

    def test_required_split_fails_before_replay_when_absent(self):
        with TemporaryDirectory() as folder:
            path = Path(folder)
            (path / "corpus.json").write_text(json.dumps({}), encoding="utf-8")
            with self.assertRaises(FileNotFoundError):
                evaluate(path, require_split=True)

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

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
        self.assertEqual(set(result["counts"]), {"manifest", "report"})
        by_family = {"manifest": 0, "report": 0}
        divergent = set()
        for row in result["cases"]:
            self.assertEqual(row["B2"], row["expected"])
            self.assertEqual(row["P"], row["expected"])
            by_family[row["group"]] += 1
            if row["expected"][0] != row["expected"][1]:
                divergent.add(row["case"])
        self.assertEqual(divergent, {"manifest.separate", "report.prepare"})
        self.assertEqual(by_family, {"manifest": 2, "report": 2})

    def test_required_split_fails_before_replay_when_absent(self):
        with TemporaryDirectory() as folder:
            path = Path(folder)
            (path / "corpus.json").write_text(json.dumps({}), encoding="utf-8")
            with self.assertRaises(FileNotFoundError):
                evaluate(path, require_split=True)

    def test_split_family_mismatch_fails_before_replay(self):
        from purposeguard.split_guard import check_split

        source = DATA.parent / "grouped-v2"
        split = json.loads((source / "split.json").read_text(encoding="utf-8"))
        next(entry for entry in split if entry["case_id"] == "manifest.separate")["family"] = "report"
        # The split still meets its isolation and family-count preflight.
        self.assertEqual(check_split(split)["families"]["holdout"], 2)
        for required in (False, True):
            with self.subTest(require_split=required), TemporaryDirectory() as folder:
                path = Path(folder)
                (path / "corpus.json").write_bytes((source / "corpus.json").read_bytes())
                (path / "split.json").write_text(json.dumps(split), encoding="utf-8")
                # Oracle deliberately absent: failure must precede prediction and scoring.
                with patch("purposeguard.grouped_benchmark._inputs") as inputs, patch(
                    "purposeguard.grouped_benchmark._cli"
                ) as replay:
                    with self.assertRaisesRegex(ValueError, "^Split/corpus family mismatch$"):
                        evaluate(path, require_split=required)
                    inputs.assert_not_called()
                    replay.assert_not_called()

    def test_invalid_split_and_case_mismatch_still_fail_before_replay(self):
        source = DATA.parent / "grouped-v2"
        split = json.loads((source / "split.json").read_text(encoding="utf-8"))
        mismatched_case = [dict(entry) for entry in split]
        next(entry for entry in mismatched_case if entry["case_id"] == "manifest.separate")["case_id"] = "manifest.other"
        for registry, message in (
            (split + [split[0]], "duplicate case ID"),
            (mismatched_case, "Split/corpus case mismatch"),
        ):
            with self.subTest(message=message), TemporaryDirectory() as folder:
                path = Path(folder)
                (path / "corpus.json").write_bytes((source / "corpus.json").read_bytes())
                (path / "split.json").write_text(json.dumps(registry), encoding="utf-8")
                with patch("purposeguard.grouped_benchmark._cli") as replay:
                    with self.assertRaisesRegex(ValueError, message):
                        evaluate(path, require_split=True)
                    replay.assert_not_called()

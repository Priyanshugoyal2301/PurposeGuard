import unittest

from purposeguard.grouped_benchmark import evaluate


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

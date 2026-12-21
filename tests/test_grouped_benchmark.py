import unittest

from purposeguard.grouped_benchmark import evaluate


class GroupedBenchmarkTest(unittest.TestCase):
    def test_grouped_scoring_uses_both_endpoints(self):
        result = evaluate()
        assert set(result["counts"]) == {"manifest", "report"}
        assert len(result["cases"]) == 6
        for row in result["cases"]:
            assert row["B2"] == row["P"] == row["expected"]
        for methods in result["counts"].values():
            for endpoints in methods.values():
                for matrix in endpoints.values():
                    assert sum(matrix[key][key] for key in matrix) == 3

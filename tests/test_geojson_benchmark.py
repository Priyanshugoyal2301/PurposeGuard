import unittest

from purposeguard.geojson_benchmark import evaluate


class GeoJSONBenchmarkTests(unittest.TestCase):
    def test_same_trace_under_counterfactual_policy(self):
        result = evaluate()
        rows = {row["case"]: row for row in result["cases"]}
        self.assertEqual(len(rows), 3)
        for row in rows.values():
            self.assertEqual(row["B2"], row["expected"])
            self.assertEqual(row["P"], row["expected"])
        self.assertEqual(rows["export"]["run_id"], rows["export_policy_counterfactual"]["run_id"])
        self.assertEqual(rows["export"]["evidence"], rows["export_policy_counterfactual"]["evidence"])
        self.assertFalse(result["exact_byte_dependency_scored"])

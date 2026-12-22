import unittest

from purposeguard.metadata_benchmark import evaluate


class MetadataBenchmarkTests(unittest.TestCase):
    def test_two_frozen_families_and_equal_input_replay(self):
        result = evaluate()
        self.assertFalse(result["exact_byte_dependency_scored"])
        self.assertEqual(len(result["cases"]), 6)
        for family in ("archive", "image"):
            rows = {r["case"]: r for r in result["cases"] if r["family"] == family}
            self.assertEqual(len(rows), 3)
            for row in rows.values():
                self.assertEqual(row["P"], row["expected"])
                self.assertEqual(row["B2"], row["expected"])
            self.assertEqual(rows["export"]["run_id"], rows["export_policy_counterfactual"]["run_id"])
            self.assertEqual(rows["export"]["evidence"], rows["export_policy_counterfactual"]["evidence"])

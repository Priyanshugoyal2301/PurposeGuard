import io
import json
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

from purposeguard.geojson_benchmark import evaluate, main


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

    def test_comparison_failure_is_redacted(self):
        for error in (OSError("local private path"), ValueError("private input detail")):
            with self.subTest(error=type(error).__name__), patch(
                    "purposeguard.geojson_benchmark.evaluate", side_effect=error):
                stdout = io.StringIO()
                with redirect_stdout(stdout):
                    self.assertEqual(main(), 2)
                self.assertEqual(json.loads(stdout.getvalue())["error"]["code"],
                                 "geojson_benchmark_failed")
                self.assertNotIn("private", stdout.getvalue())

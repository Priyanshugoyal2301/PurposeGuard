"""Check exact projections, frozen witness scoring and the actual comparison entry point."""
import copy
import json
import subprocess
import sys
import unittest
from unittest.mock import patch

from purposeguard import sqlite_staged_benchmark as bench
from purposeguard import sqlite_staged_trial as trial


class SqliteStagedBenchmarkTests(unittest.TestCase):
    def test_partial_mask_preserves_event_identity_and_original_complete_run(self):
        oracle = trial._oracle()
        row = next(item for item in oracle["cases"] if item["case_id"] == "relay_partial_deny")
        config = {key: row[key] for key in bench._CONFIG_FIELDS}
        actual = trial.run_trial("relay")
        before = copy.deepcopy(actual)
        contract, manifest, events = bench._project(actual, config, oracle["partial_gap"])
        self.assertEqual(actual, before)
        self.assertEqual(events, [actual["observations"][n] for n in (0, 1, 3)])
        self.assertEqual(manifest["run_health"], "partial")
        self.assertEqual(manifest["event_count"], 3)
        self.assertEqual(manifest["coverage_gaps"], [oracle["partial_gap"]])
        self.assertEqual(manifest["run_id"], actual["manifest"]["run_id"])
        self.assertEqual(manifest["resource_roles"], actual["manifest"]["resource_roles"])
        self.assertEqual([rule["effect"] for rule in contract["direct_rules"]], ["allow", "allow", "deny"])
        self.assertEqual([rule["effect"] for rule in contract["path_rules"]], ["allow", "deny", "deny"])
        for changed in (
            dict(config, omit_event_id="e2"), dict(config, omit_event_id=None),
            dict(config, workflow="direct"), dict(config, expected=row["expected"]),
        ):
            with self.assertRaises(trial.TrialError):
                bench._project(actual, changed, oracle["partial_gap"])

    def test_rule_id_alignment_reorders_only_and_refuses_missing_or_duplicate_ids(self):
        original = [dict(rule_id=key, value=index) for index, key in enumerate(bench.ENDPOINTS)]
        shuffled = list(reversed(original))
        self.assertEqual(bench._ordered_findings(shuffled), original)
        for malformed in (original[:-1], original[:-1] + [original[0]],
                          original[:-1] + [dict(rule_id="unknown")]):
            with self.assertRaises(trial.TrialError):
                bench._ordered_findings(malformed)

    def test_frozen_evidence_scoring_rejects_wrong_ids_and_unwarranted_path_kind(self):
        case = next(item for item in trial._oracle()["cases"] if item["case_id"] == "relay_export")
        expected = case["expected"]
        evidence = bench._expected_evidence(case)
        findings = [dict(rule_id=endpoint, verdict=verdict, **witness,
                         limitation="Same-actor ordered observations do not establish actual content transfer.")
                    for endpoint, verdict, witness in zip(bench.ENDPOINTS, expected, evidence)]
        score = bench._score(findings, expected, evidence)
        self.assertTrue(all(score["verdict_matches"]))
        self.assertTrue(all(score["evidence_matches"]))
        for index, change in (
            (5, {"event_ids": ["e1", "e4"], "evidence_kind": "possible_dependency"}),
            (4, {"event_ids": ["e1", "e4"]}),
            (3, {"evidence_kind": "observed"}),
            (3, {"limitation": "Verified actual content transfer."}),
        ):
            altered = copy.deepcopy(findings)
            altered[index].update(change)
            self.assertFalse(bench._score(altered, expected, evidence)["evidence_matches"][index])

    def test_actual_comparison_uses_only_three_real_trials_and_all_seven_rows(self):
        with patch.object(bench, "run_trial", wraps=bench.run_trial) as actual:
            result = bench.evaluate()
        self.assertEqual([call.args[0] for call in actual.call_args_list], ["preview", "relay", "direct"])
        self.assertEqual(result["actual_executions"], 3)
        self.assertEqual(result["replay_only_cases"], 4)
        self.assertEqual(result["split"], "development")
        self.assertFalse(result["exact_byte_dependency_scored"])
        self.assertEqual(result["failures"], [])
        self.assertEqual(result["paired_verdict_agreements"], 42)
        for method in ("P", "B2"):
            self.assertEqual(result["methods"][method]["total"], 42)
            self.assertEqual(result["methods"][method]["correct_verdicts"], 42)
            self.assertEqual(result["methods"][method]["correct_verdict_and_evidence"], 42)
        cases = {item["case_id"]: item for item in result["cases"]}
        self.assertEqual(len(cases), 7)
        self.assertEqual(cases["relay_export"]["events"], cases["relay_deny"]["events"])
        self.assertEqual(cases["direct_export"]["events"], cases["direct_deny"]["events"])
        self.assertEqual(cases["relay_partial_allow"]["events"], cases["relay_partial_deny"]["events"])
        self.assertEqual(cases["relay_partial_deny"]["events"],
                         [e for e in cases["relay_export"]["events"] if e["event_id"] != "e3"])
        self.assertEqual(cases["relay_export"]["P"][5]["verdict"], "inconclusive")
        self.assertEqual(cases["direct_export"]["P"][5]["evidence_kind"], "possible_dependency")

    def test_actual_cli_redacts_invalid_arguments_and_checks_full_results(self):
        command = [sys.executable, "-B", "-m", "purposeguard.sqlite_staged_benchmark"]
        bad = subprocess.run(command + ["private-path"], capture_output=True, timeout=15)
        self.assertEqual(bad.returncode, 2)
        self.assertNotIn(b"private", bad.stdout)
        self.assertFalse(bad.stderr)
        good = subprocess.run(command, capture_output=True, timeout=30)
        self.assertEqual(good.returncode, 0)
        self.assertFalse(good.stderr)
        result = json.loads(good.stdout)
        self.assertEqual(result["failures"], [])
        self.assertEqual(result["methods"]["P"]["correct_verdict_and_evidence"], 42)
        self.assertEqual(result["methods"]["B2"]["correct_verdict_and_evidence"], 42)


if __name__ == "__main__":
    unittest.main()

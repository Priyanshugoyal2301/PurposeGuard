"""Standalone judge tests; none of these cases loads H1 answers or runs a detector."""
from contextlib import redirect_stdout
from copy import deepcopy
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from purposeguard import holdout_judge as j


def fact(verdict, kind="insufficient", ids=()):
    return dict(verdict=verdict, evidence_kind=kind, event_ids=list(ids))


def toy():
    truth = {("toy", "complete-allow"): {"seen": fact(j.C, "observed", ["e1"]),
                                         "path": fact(j.C, "possible_dependency", ["e1", "e2"])}}
    inp = {"contract": {"direct_rules": [{"id": "seen", "effect": "allow"}],
                        "path_rules": [{"id": "path", "effect": "allow"}]},
           "events": [{"event_id": "e1"}, {"event_id": "e2"}],
           "manifest": {"run_health": "complete", "event_count": 2, "coverage_gaps": []}}
    expected = next(iter(truth.values()))
    findings = [dict(rule_id=key, **value) for key, value in expected.items()]
    inputs = [{"family": "toy", "view": "complete-allow", "input": inp}]
    rows = [dict(family="toy", view="complete-allow", input_sha256=j.digest(j.canonical(inp)),
                 P=deepcopy(findings), B2=deepcopy(findings[::-1]))]
    return inputs, rows, truth


def save(folder, obj, name):
    raw = j.canonical(obj)
    (folder / (name + ".json")).write_bytes(raw)
    return j.digest(raw)


class JudgeTests(unittest.TestCase):
    def test_extracts_all_methods_by_id_not_order(self):
        cells = j.compare_cells(*toy())
        result = j.summarize(cells)
        self.assertEqual(result["pooled"]["paired_exact"]["both_correct"], 2)
        self.assertEqual(result["by_endpoint_kind"]["path"]["methods"]["B2"]["exact"], 1)
        self.assertIsNone(result["pooled"]["methods"]["P"]["strict_balanced_accuracy"])

    def test_wrong_witness_is_a_mismatch_not_an_exclusion(self):
        inputs, preds, truth = toy()
        preds[0]["P"][1]["event_ids"].reverse()
        result = j.summarize(j.compare_cells(inputs, preds, truth))
        self.assertEqual(result["pooled"]["methods"]["P"]["correct_verdict"], 2)
        self.assertEqual(result["pooled"]["methods"]["P"]["exact"], 1)
        self.assertEqual(result["mismatches"][0]["actual"]["event_ids"], ["e2", "e1"])
        self.assertEqual(result["pooled"]["paired_exact"]["B2_only"], 1)

    def test_reject_missing_duplicate_and_extra_rows_or_rules(self):
        for fault in ("missing_view", "duplicate_view", "missing_rule", "duplicate_rule", "extra_rule",
                      "duplicate_input", "extra_field", "wrong_verdict"):
            with self.subTest(fault=fault):
                inputs, preds, truth = toy()
                if fault == "missing_view":
                    preds.clear()
                elif fault == "duplicate_view":
                    preds.append(preds[0])
                elif fault == "missing_rule":
                    preds[0]["B2"].pop()
                elif fault == "duplicate_rule":
                    preds[0]["P"].append(preds[0]["P"][0])
                elif fault == "extra_rule":
                    preds[0]["P"].append(dict(preds[0]["P"][0], rule_id="extra"))
                elif fault == "duplicate_input":
                    inputs.append(inputs[0])
                elif fault == "extra_field":
                    preds[0]["P"][0]["unexpected"] = 0
                else:
                    preds[0]["P"][0]["verdict"] = "maybe"
                with self.assertRaises(ValueError):
                    j.compare_cells(inputs, preds, truth)

    def test_modified_row_hash_and_view_semantics_rejected(self):
        for fault in ("hash", "health", "effect", "event_count"):
            inputs, preds, truth = toy()
            data = inputs[0]["input"]
            if fault == "hash":
                preds[0]["input_sha256"] = "0" * 64
            else:
                if fault == "health":
                    data["manifest"]["run_health"] = "failed"
                elif fault == "effect":
                    data["contract"]["path_rules"][0]["effect"] = "deny"
                else:
                    data["manifest"]["event_count"] = 0
                preds[0]["input_sha256"] = j.digest(j.canonical(data))
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                j.compare_cells(inputs, preds, truth)

    def test_strict_abstention_balancing_macro_and_unsupported_decisions(self):
        # Family x contains a single absent class; family y a real abstention error.
        pairs = [("x", j.C, j.C, j.C)] * 3 + [("y", j.C, j.V, j.C),
                 ("y", j.V, j.U, j.V), ("y", j.U, j.V, j.U)]
        cells = [dict(family=f, view="demo", kind="direct", rule=str(i),
                      expected=fact(e), P=fact(p), B2=fact(b)) for i,(f,e,p,b) in enumerate(pairs)]
        s = j.summarize(cells)
        m = s["pooled"]["methods"]["P"]
        self.assertEqual(m["strict_balanced_accuracy"], 0.375)
        self.assertEqual(m["coverage"], 5/6)
        self.assertEqual(m["expected_decidable_coverage"], 4/5)
        self.assertEqual(m["unsupported_decisions"], 1)
        self.assertEqual(s["family_macro"]["strict_balanced_accuracy"]["families"], ["y"])
        self.assertEqual(s["family_macro"]["exact_rate"]["means"]["P"], .5)
        self.assertEqual(s["pooled"]["paired_exact"]["B2_only"], 3)
        self.assertIsNone(s["by_endpoint_kind"]["path"]["methods"]["B2"]["coverage"])

    def test_seal_checked_against_independently_recorded_digest(self):
        with TemporaryDirectory() as folder:
            d = Path(folder)
            i, p, _ = toy()
            ih = save(d, {"version":1,"rows":i}, "inputs")
            ph = save(d, {"version":1,"input_sha256":ih,"rows":p}, "predictions")
            ch = save(d, {"toy_fixture":True}, "capture")
            seals = dict(input_sha256=ih, prediction_sha256=ph, capture_sha256=ch)
            sh = save(d, seals, "seal")
            self.assertEqual(j.load_sealed(d, sh)[:2], (i, p))
            (d / "predictions.json").write_bytes(b"{}")
            with self.assertRaises(ValueError):
                j.load_sealed(d, sh)
            seals["prediction_sha256"] = j.digest(b"{}")
            save(d, seals, "seal")
            with self.assertRaises(ValueError):
                j.load_sealed(d, sh)

    def test_reject_duplicate_json_key_even_if_digest_matches(self):
        with TemporaryDirectory() as name:
            path = Path(name) / "x"
            content = b'{"key":1,"key":2}'
            path.write_bytes(content)
            with self.assertRaises(ValueError):
                j.checked_json(path, j.digest(content), 32)

    def test_bad_seal_cli_does_not_access_oracles(self):
        with TemporaryDirectory() as folder, redirect_stdout(io.StringIO()) as out:
            with patch.object(j, "load_oracles", side_effect=AssertionError("opened too early")):
                self.assertEqual(j.main([folder, "--seal-sha256", "0"*64]), 2)
            self.assertEqual(json.loads(out.getvalue()), {"error":"holdout_judge_invalid_input"})

"""Offline review acceptance checks against a separate tiny integer validation workflow."""
from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from purposeguard import schema_review_report as report
from purposeguard import schema_validation_trial as trial


class SchemaReviewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Different schema and records from the preserved primary worksheet; no private asset reads.
        with TemporaryDirectory() as work:
            root = Path(work)
            expected = {
                "valid": '{"error_count":0,"keywords":[],"valid":true}\n',
                "invalid": '{"error_count":2,"keywords":["enum","minimum"],"valid":false}\n'}
            assets = {"schema.json": b'{"enum":[4,5],"minimum":4}\n', "valid.json": b"5\n",
                      "invalid.json": b"-2\n", "oracle.json": json.dumps({"cases": {
                          v: dict(export_ascii=s, preview_files_created=0, export_files_created=1)
                          for v, s in expected.items()}}).encode()}
            for name, data in assets.items():
                (root / name).write_bytes(data)
            with patch.object(trial, "DATA", root), patch.object(trial, "PINS", {
                name: (len(body), sha256(body).hexdigest()) for name, body in assets.items()
            }):
                cls.runs = {(v, m): trial.run_trial(v, m) for v in expected for m in ("preview", "export")}

    def invoke(self, args):
        stdout, stderr = StringIO(), StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = report.main(args)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_domain_health_and_both_reviewers_are_separate(self):
        for (v, mode), data in self.runs.items():
            with self.subTest(variant=v, mode=mode):
                html = report.render_review(data)
                for expected in (f'<strong>{v.capitalize()}</strong>', '<strong>complete</strong>',
                                 'PurposeGuard (P)', 'Context-aware baseline (B2)', 'not a security assessment',
                                 'does not replace the preserved primary research measurements', 'schema-wrapper'):
                    self.assertIn(expected, html)
                self.assertEqual('enum, minimum' in html, v == "invalid")
                self.assertEqual('Counterfactual:' in html, mode == "export")
                if mode == "preview":
                    self.assertEqual(html.count('no event IDs'), 2)
                    self.assertNotIn('id="event-e3"', html)
                else:
                    self.assertEqual(html.count('href="#event-e3"'), 4)
                    self.assertIn('no second workload run', html)
                    self.assertIn(data["checks"]["output_sha256"], html)
                    self.assertEqual(html.count('<strong>Violation</strong>'), 2)
                self.assertNotIn("elapsed_ns", html)
                self.assertNotIn("<script", html.lower())
                self.assertIn("default-src 'none'", html)

    def test_render_does_not_invoke_runner_and_does_not_disclose_timing(self):
        data = deepcopy(self.runs["valid", "preview"])
        before = report.render_review(data)
        data["observations"][1]["elapsed_ns"] = 9007199254740991
        with patch.object(report, "run_trial", side_effect=AssertionError):
            self.assertEqual(report.render_review(data), before)

    def test_fails_closed_on_corrupt_typed_evidence(self):
        mutations = (
            (("scope",), "<b>private</b>"), (("manifest","event_count"), True),
            (("manifest","workflow_id"), "preview"), (("manifest","resource_roles","schema"), "fixture_input"),
            (("observations",1,"sequence"), True), (("observations",1,"result"), "failed"),
            (("observations",1,"elapsed_ns"), -1), (("observations",0,"actor_id"), "private"),
            (("summary","error_count"), 2.0), (("summary","valid"), 0),
            (("checks","cleanup_verified"), 1), (("checks","output_bytes"), 0),
            (("checks","output_sha256"), "1"*64), (("checks","files_created"), True),
            (("comparisons","recorded_policy","B2",0,"event_ids"), ["e2"]),
            (("comparisons","recorded_policy","P",0,"evidence_kind"), "insufficient"),
            (("comparisons","counterfactual_deny_replay","write_effect"), "allow"),
            (("comparisons","counterfactual_deny_replay","B2",2,"verdict"), "inconclusive"),
            (("comparisons","recorded_policy","P",1,"rule_id"), "schema_read"),
            (("comparisons","recorded_policy","P",1,"limitation"), "private/path"),
            (("comparisons","recorded_policy","B2",1,"extra"), "<img>"),
        )
        for path, value in mutations:
            data = deepcopy(self.runs["invalid", "export"])
            dest = data
            for step in path[:-1]:
                dest = dest[step]
            dest[path[-1]] = value
            with self.subTest(path=path), self.assertRaises(ValueError):
                report.render_review(data)

    def test_missing_evidence_is_not_a_default(self):
        data = deepcopy(self.runs["valid", "export"])
        del data["comparisons"]["counterfactual_deny_replay"]
        with self.assertRaises(ValueError):
            report.render_review(data)
        data = deepcopy(self.runs["valid", "preview"])
        data["comparisons"]["recorded_policy"]["P"][2]["event_ids"] = ["e3"]
        with self.assertRaises(ValueError):
            report.render_review(data)

    def test_cli_writes_new_only_after_one_fixed_run(self):
        with TemporaryDirectory() as work, patch.object(report, "run_trial",
                return_value=self.runs["invalid", "preview"]) as run:
            target = Path(work) / "inspect.html"
            args = ["invalid", "preview", "--out", str(target)]
            self.assertEqual(self.invoke(args), (0, "", ""))
            expected = report.render_review(self.runs["invalid", "preview"])
            self.assertEqual(target.read_text(encoding="utf-8"), expected)
            self.assertEqual(self.invoke(args), (2, "", "purposeguard: fixed schema report failed\n"))
            self.assertEqual(target.read_text(encoding="utf-8"), expected)
            run.assert_called_once_with("invalid", "preview")

    def test_wrong_selected_outcome_cannot_be_presented(self):
        with patch.object(report, "run_trial", return_value=self.runs["valid", "preview"]):
            self.assertEqual(self.invoke(["invalid", "preview"]), (2, "", "purposeguard: fixed schema report failed\n"))

    def test_bad_selection_never_runs_or_echoes_user_text(self):
        with patch.object(report, "run_trial") as run:
            for args in (["--out"], ["../../secret", "preview"], ["valid", "preview", "--out", "secret.txt"],
                         ["valid", "export", "--out", "//server/private.html"], ["valid", "export", "extra"]):
                self.assertEqual(self.invoke(args), (2, "", "purposeguard: fixed schema report failed\n"))
            self.assertEqual(self.invoke(["--help"]), (0, report.USAGE + "\n", ""))
            run.assert_not_called()

    def test_runner_failure_does_not_publish_or_echo(self):
        with TemporaryDirectory() as work, patch.object(report, "run_trial", side_effect=OSError("/private")):
            target = Path(work) / "inspect.html"
            self.assertEqual(self.invoke(["invalid","export","--out",str(target)]),
                             (2, "", "purposeguard: fixed schema report failed\n"))
            self.assertFalse(target.exists())


if __name__ == "__main__":
    unittest.main()

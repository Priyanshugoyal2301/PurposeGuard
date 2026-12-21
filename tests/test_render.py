"""Check offline HTML and parity with the replay CLI's JSON findings."""
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
import unittest

from purposeguard.render import render_report

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "fixtures" / "synthetic"


def run_cli(contract, manifest, trace, fmt):
    args = [sys.executable, "-B", "-m", "purposeguard.replay",
            "--contract", str(FIX / "contracts" / f"{contract}.json"),
            "--manifest", str(FIX / "manifests" / f"{manifest}.json"),
            "--trace", str(FIX / "traces" / f"{trace}.jsonl"), "--format", fmt]
    return subprocess.run(args, cwd=ROOT, check=True, capture_output=True, timeout=30).stdout


class RenderTests(unittest.TestCase):
    def test_cli_preserves_json_findings_and_offline_labels(self):
        for contract, manifest, trace in (
            ("preview", "preview", "shared"), ("export", "export", "shared"),
            ("preview", "partial", "partial"), ("preview", "failed", "failed"),
        ):
            with self.subTest(manifest=manifest):
                document = json.loads(run_cli(contract, manifest, trace, "json"))
                html = run_cli(contract, manifest, trace, "html").decode("utf-8")
                self.assertEqual(html, render_report(document) + "\n")
                self.assertIn(f"{document['run_health'].title()}.</strong>", html)
                self.assertLess(html.index('id="coverage"'), html.index('id="results"'))
                self.assertNotRegex(html, r'<(?:script|iframe|link)\b|(?:src|href)="https?://')
                self.assertIn("default-src 'none'", html)
                for row in document["findings"]:
                    self.assertIn(f"Rule <code>{row['rule_id']}</code>", html)

    def test_utf8_report_is_repeatable(self):
        args = ("preview", "preview", "shared", "html")
        self.assertEqual(run_cli(*args), run_cli(*args))

    def test_escapes_plain_text_and_preserves_evidence_order(self):
        report = json.loads((ROOT / "schemas/examples/report.json").read_text(encoding="utf-8"))
        report = deepcopy(report)
        report["coverage_gaps"] = ["Risks < limits & audit > checklist"]
        row = report["findings"][0]
        row.update(evidence_kind="possible_dependency", event_ids=["evt-02", "evt-01"])
        html = render_report(report)
        self.assertIn("Risks &lt; limits &amp; audit &gt; checklist", html)
        self.assertLess(html.index("<code>evt-02</code>"), html.index("<code>evt-01</code>"))
        self.assertIn("not proof that content transferred", html)
        self.assertNotIn("Risks < limits", html)

    def test_failed_empty_and_unsupported_report(self):
        report = json.loads((ROOT / "schemas/examples/report.json").read_text(encoding="utf-8"))
        report.update(run_health="failed", findings=[])
        html = render_report(report)
        self.assertIn("Failed.", html)
        self.assertIn("Conforms on this trace (0)", html)
        with self.assertRaisesRegex(ValueError, "Unsupported"):
            render_report(dict(report, schema_version="2.0"))

from itertools import product
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from purposeguard.document_trial import run_trial
from purposeguard.purpose_intake import CHOICES, TASKS, intake
from purposeguard.replay import replay


class PurposeIntakeTests(unittest.TestCase):
    def test_suggestions_and_declared_review_do_not_fill_unknowns(self):
        result = intake("export", reviewed=True)
        self.assertIsNone(result["contract"])
        self.assertEqual([row["decision"] for row in result["checklist"]], ["unknown", "unknown"])
        self.assertEqual([row["suggestion"] for row in result["checklist"]], ["allow", "allow"])

    def test_unconfirmed_explicit_decisions_do_not_generate_contract(self):
        self.assertIsNone(intake("preview", "allow", "deny")["contract"])

    def test_explicit_choices_not_suggestions_determine_rules(self):
        preview = intake("preview", "allow", "deny", reviewed=True)["contract"]
        export = intake("export", "allow", "allow", reviewed=True)["contract"]
        opposite = intake("export", "deny", "deny", reviewed=True)["contract"]
        self.assertEqual(preview["direct_rules"][1]["effect"], "deny")
        self.assertEqual(export["direct_rules"][1]["effect"], "allow")
        self.assertEqual([row["effect"] for row in opposite["direct_rules"]], ["deny", "deny"])

    def test_cli_and_replay_actual_benign_document_capture(self):
        command = [sys.executable, "-B", "-m", "purposeguard.purpose_intake",
                   "--task", "export", "--read", "allow", "--write", "deny", "--reviewed"]
        result = json.loads(subprocess.check_output(command))
        trial = run_trial("export")
        self.assertTrue(trial["fixture_check_passed"])
        events = trial["observations"]
        manifest = {
            "schema_version": "1.0", "run_id": trial["report"]["run_id"], "workflow_id": "export",
            "run_health": "complete", "coverage_gaps": [], "event_count": len(events),
            "observed_event_classes": ["file_read", "file_write"],
            "resource_roles": {"garden": "fixture_input", "reading": "fixture_input",
                               "document-manifest": "fixture_output"},
        }
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            contract, facts, trace = (base / name for name in ("contract.json", "manifest.json", "trace.jsonl"))
            contract.write_text(json.dumps(result["contract"]), encoding="utf-8")
            facts.write_text(json.dumps(manifest), encoding="utf-8")
            trace.write_text("".join(json.dumps(event) + "\n" for event in events), encoding="utf-8")
            report = replay(contract, facts, trace)
        verdicts = {finding["rule_id"]: finding["verdict"] for finding in report["findings"]}
        self.assertEqual(verdicts, {"read_input": "conforms_on_observed_trace", "write_output": "violation"})

    def test_all_fixed_choices_compile_only_with_declared_review_and_no_unknown(self):
        for task, read, write, reviewed in product(TASKS, CHOICES, CHOICES, (False, True)):
            with self.subTest(task=task, read=read, write=write, reviewed=reviewed):
                result = intake(task, read, write, reviewed=reviewed)
                expected = reviewed and "unknown" not in (read, write)
                self.assertEqual(result["contract"] is not None, expected)
                if expected:
                    self.assertEqual([r["effect"] for r in result["contract"]["direct_rules"]], [read, write])

    def test_arg_errors_do_not_echo_raw_values(self):
        command = [sys.executable, "-B", "-m", "purposeguard.purpose_intake",
                   "--task", "private unrecognized detail"]
        result = subprocess.run(command, capture_output=True)
        self.assertEqual(result.returncode, 2)
        self.assertNotIn(b"private", result.stdout + result.stderr)

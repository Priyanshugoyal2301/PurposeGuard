"""End-to-end guards for review intent and evidence identity selectors."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from unittest.mock import patch

from purposeguard.__main__ import main
from purposeguard.assessment_identity import main as identity_main


class DecisionOptionTests(unittest.TestCase):
    def test_repeated_review_choices_reject_before_compilation_execution_or_output(self):
        options = ["--task=export", "--read=allow", "--write=allow", "--reviewed"]
        duplicates = (("--task", "preview"), ("--read", "deny"), ("--write", "deny"),
                      ("--write", "allow"))
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "unused.html"
            for command in ("purpose", "review", "report"):
                for opt, value in duplicates:
                    for args in ([opt, value, *options], [*options, opt, value]):
                        with self.subTest(command=command, args=args), \
                             patch("purposeguard.review_demo.run_trial") as run, \
                             redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()):
                            suffix = ["--out", str(target)] if command == "report" else []
                            self.assertEqual(main([command, *args, *suffix]), 2)
                            self.assertEqual(out.getvalue(), "")
                            run.assert_not_called()
                            self.assertFalse(target.exists())

    def test_repeated_identity_paths_reject_without_reading_files(self):
        for name in ("--prior", "--candidate"):
            for a, b in (("one", "two"), ("two", "one"), ("one", "one")):
                other = "--candidate" if name == "--prior" else "--prior"
                with self.subTest(name=name, a=a, b=b), patch("purposeguard.assessment_identity._snapshot") as read, \
                     redirect_stdout(StringIO()) as out:
                    self.assertEqual(identity_main([other, "other", name, a, f"{name}={b}"]), 2)
                    result = json.loads(out.getvalue())
                    self.assertEqual(result["status"], "reassessment_required")
                    self.assertFalse(result["prior_evidence_applicable"])
                    read.assert_not_called()

    def test_public_replay_argument_errors_do_not_echo_caller_values(self):
        marker = "private-inert-value"
        result = subprocess.run([sys.executable, "-B", "-m", "purposeguard", "replay",
                                 "--format", marker], capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertNotIn(marker, result.stdout + result.stderr)

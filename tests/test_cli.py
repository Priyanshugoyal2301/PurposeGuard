import contextlib
import io
import json
import subprocess
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from purposeguard.__main__ import main


class UnifiedCliTests(unittest.TestCase):
    def test_top_help_lists_review_and_does_not_dispatch(self):
        with patch("purposeguard.__main__._dispatch") as dispatch:
            with contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(main(["--help"]), 0)
            self.assertIn("python -m purposeguard review", output.getvalue())
            self.assertIn("arbitrary package execution", output.getvalue())
            dispatch.assert_not_called()

    def test_unknown_command_and_hidden_worker_never_dispatch(self):
        with patch("purposeguard.__main__._dispatch") as dispatch:
            with contextlib.redirect_stderr(io.StringIO()) as output:
                self.assertEqual(main(["private unsupported command"]), 2)
                self.assertEqual(main(["observer", "missing", "--worker"]), 2)
            self.assertNotIn("private", output.getvalue())
            dispatch.assert_not_called()

    def test_direct_exit_code_and_redacted_diagnostics(self):
        old = sys.argv
        def entry(options):
            self.assertEqual(options, ["--prior", "private path"])
            print("private diagnostic", file=sys.stderr)
            return 1
        with patch("purposeguard.__main__.import_module", return_value=SimpleNamespace(main=entry)) as load:
            with contextlib.redirect_stderr(io.StringIO()) as output:
                self.assertEqual(main(["identity", "--prior", "private path"]), 1)
            self.assertNotIn("private", output.getvalue())
            load.assert_called_once_with("purposeguard.assessment_identity")
        self.assertIs(sys.argv, old)

    def test_legacy_entry_gets_fixed_program_name_and_restores_argv(self):
        old = sys.argv
        def entry():
            self.assertEqual(sys.argv, ["python -m purposeguard observer", "open-only"])
            raise SystemExit(2)
        with patch("purposeguard.__main__.import_module", return_value=SimpleNamespace(main=entry)):
            self.assertEqual(main(["observer", "open-only"]), 2)
        self.assertIs(sys.argv, old)

    def test_real_unified_review_keeps_no_execution_decision(self):
        result = json.loads(subprocess.check_output([
            sys.executable, "-B", "-m", "purposeguard", "review", "--task", "export",
            "--read", "allow", "--write", "deny", "--reviewed",
        ]))
        self.assertEqual(result["status"], "blocked_by_demo_gate")
        self.assertIs(result["execution_attempted"], False)

    def test_unexpected_import_and_entry_errors_are_redacted(self):
        old = sys.argv

        def fail(_options):
            raise RuntimeError("private entry detail")

        cases = (
            {"side_effect": ImportError("private import detail")},
            {"return_value": SimpleNamespace(main=fail)},
        )
        for options in cases:
            with self.subTest(options=options):
                with patch("purposeguard.__main__.import_module", **options):
                    with contextlib.redirect_stderr(io.StringIO()) as output:
                        self.assertEqual(main(["identity"]), 2)
                self.assertEqual(output.getvalue(), "PurposeGuard identity could not complete.\n")
                self.assertIs(sys.argv, old)

    def test_keyboard_interrupt_propagates_without_changing_argv(self):
        old = sys.argv
        with patch("purposeguard.__main__.import_module", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                main(["review"])
        self.assertIs(sys.argv, old)

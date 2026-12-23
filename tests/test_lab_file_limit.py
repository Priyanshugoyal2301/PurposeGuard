"""Tests for the separate fixed benign file-size control."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from purposeguard import lab_file_limit as lab


def _child(outcome="expected_efbig"):
    return dict(outcome=outcome, effective_rlimits={key: cap for key, (_, cap) in lab.LIMITS.items()})


def _wire(value):
    return json.dumps(value).encode("ascii")


class LabFileLimitTests(unittest.TestCase):
    def test_child_receipt_allows_only_consistent_expected_or_negative_outcomes(self):
        self.assertEqual(lab._parse_child(_wire(_child())), _child())
        skipped = dict(outcome="inherited_file_limit_lower", effective_rlimits=None)
        self.assertEqual(lab._parse_child(_wire(skipped)), skipped)
        for label in ("initial_write_incomplete", "different_write_error", "append_not_denied", "file_size_changed"):
            with self.subTest(label=label):
                value = _child(label)
                self.assertEqual(lab._parse_child(_wire(value)), value)
        inherited_lower = _child()
        inherited_lower["effective_rlimits"]["cpu_seconds"] = 1
        self.assertEqual(lab._parse_child(_wire(inherited_lower)), inherited_lower)

    def test_child_receipt_rejects_bad_fields_types_limits_and_size(self):
        good = _wire(_child())
        malformed = [
            b"", b"\xff", b"[]", good + b"{}", good.ljust(lab.OUTPUT_PARSE_LIMIT + 1, b" "),
            b'{"outcome":NaN}', b'["' + b"a" * lab.OUTPUT_PARSE_LIMIT + b'"]',
            good.replace(b'"outcome":', b'"outcome":"expected_efbig","outcome":', 1),
            good.replace(b'"cpu_seconds":', b'"cpu_seconds":2,"cpu_seconds":', 1),
        ]
        for value in (
            dict(_child(), secret="private-value"), dict(_child(), outcome="private-value"),
            dict(_child(), outcome=[]), dict(_child(), effective_rlimits=None),
            dict(_child(), effective_rlimits=[]), _child("inherited_file_limit_lower"),
        ):
            malformed.append(_wire(value))
        for key, bad in (
            ("cpu_seconds", True), ("cpu_seconds", 2.0), ("cpu_seconds", 0), ("cpu_seconds", 3),
            ("file_size_bytes", 4095), ("file_size_bytes", 4097), ("file_size_bytes", "4096"),
            ("address_space_bytes", -1), ("open_files", 33), ("open_files", None),
        ):
            value = _child()
            value["effective_rlimits"][key] = bad
            malformed.append(_wire(value))
        for key in ("outcome", "effective_rlimits"):
            value = _child()
            del value[key]
            malformed.append(_wire(value))
        value = _child()
        value["effective_rlimits"]["other"] = 1
        malformed.append(_wire(value))
        for index, data in enumerate(malformed):
            with self.subTest(index=index), self.assertRaises((ValueError, RecursionError)):
                lab._parse_child(data)

    def test_nonlinux_and_privileged_contexts_do_not_run(self):
        with patch.object(lab, "_child_trial", side_effect=AssertionError("unexpected trial")):
            with patch.object(lab.sys, "platform", "win32"):
                result = lab.probe()
            self.assertEqual(result["reason"], "unsupported_platform")
            self.assertEqual(result["status"], "not_ready")
            # create=True permits this pure test when Windows lacks geteuid.
            with patch.object(lab.sys, "platform", "linux"), patch.object(lab.os, "geteuid", return_value=0, create=True):
                result = lab.probe()
            self.assertEqual(result["reason"], "nonroot_required")
            self.assertEqual(result["fixed_child"]["outcome"], "not_started")

    def test_run_fixed_verifies_file_independently_and_uses_fixed_invocation(self):
        folders = []
        def pretend_child(command, **options):
            self.assertEqual(command, [sys.executable, "-I", "-S", "-B", "-c", lab.CHILD])
            self.assertEqual(options["env"], {})
            self.assertEqual(options["stdin"], subprocess.DEVNULL)
            self.assertEqual(options["stderr"], subprocess.DEVNULL)
            self.assertEqual(options["timeout"], 5)
            self.assertFalse(options["check"])
            scratch = options["cwd"]
            folders.append(scratch)
            (scratch / "fixture.bin").write_bytes(lab.FIXTURE)
            options["stdout"].write(_wire(_child()))
            return subprocess.CompletedProcess(command, 0)
        with tempfile.TemporaryDirectory() as pinned, patch.object(
            lab, "SCRATCH_ROOT", Path(pinned)
        ), patch.object(lab.subprocess, "run", side_effect=pretend_child):
            result = lab._child_trial()
            self.assertEqual(folders[0].parent, Path(pinned))
            self.assertFalse(folders[0].exists())
        self.assertEqual(result["outcome"], "expected_efbig")
        self.assertTrue(result["parent_fixture_verified"])
        self.assertEqual(result["cleanup"], "scratch_path_absent")
        self.assertNotIn(str(folders[0]), json.dumps(result))

    def test_expected_child_receipt_alone_does_not_verify_file(self):
        for content in (None, b"", b"P" * 4095, b"P" * 4097, b"X" * 4096):
            def pretend_child(command, **options):
                if content is not None:
                    (options["cwd"] / "fixture.bin").write_bytes(content)
                options["stdout"].write(_wire(_child()))
                return subprocess.CompletedProcess(command, 0)
            with self.subTest(length=None if content is None else len(content)), tempfile.TemporaryDirectory() as scratch, patch.object(
                lab.subprocess, "run", side_effect=pretend_child
            ):
                result = lab._run_fixed(Path(scratch))
                self.assertEqual(result["outcome"], "expected_efbig")
                self.assertIs(result["parent_fixture_verified"], False)

    def test_parent_file_check_rejects_nonregular_and_hardlinked_files(self):
        with tempfile.TemporaryDirectory() as scratch:
            folder = Path(scratch)
            fixture = folder / "fixture.bin"
            fixture.mkdir()
            self.assertFalse(lab._verify_fixture(folder))
            fixture.rmdir()
            fixture.write_bytes(lab.FIXTURE)
            self.assertTrue(lab._verify_fixture(folder))
            alias = folder / "alias.bin"
            try:
                os.link(fixture, alias)
            except OSError:
                # Hardlink availability varies by local filesystem.
                self.skipTest("hardlink unavailable")
            self.assertFalse(lab._verify_fixture(folder))

    def test_failed_child_or_invalid_output_never_inspects_a_fixture(self):
        cases = (
            (1, _wire(_child()), "child_failed"),
            (0, b"private-details", "invalid_child_receipt"),
            (0, _wire(_child()).ljust(lab.OUTPUT_PARSE_LIMIT + 1, b" "), "invalid_child_receipt"),
            (0, _wire(_child("append_not_denied")), "append_not_denied"),
            (0, _wire(_child("different_write_error")), "different_write_error"),
            (0, _wire(_child("initial_write_incomplete")), "initial_write_incomplete"),
            (0, _wire(_child("file_size_changed")), "file_size_changed"),
            (0, _wire(dict(outcome="inherited_file_limit_lower", effective_rlimits=None)), "inherited_file_limit_lower"),
        )
        for code, output, expected in cases:
            def pretend_child(command, **options):
                options["stdout"].write(output)
                return subprocess.CompletedProcess(command, code)
            with self.subTest(expected=expected), tempfile.TemporaryDirectory() as folder, patch.object(
                lab.subprocess, "run", side_effect=pretend_child
            ), patch.object(lab, "_verify_fixture", side_effect=AssertionError("unexpected read")):
                result = lab._run_fixed(Path(folder))
                self.assertEqual(result["outcome"], expected)
                self.assertIsNone(result["parent_fixture_verified"])
                self.assertNotIn("private", json.dumps(result))

    def test_timeout_cleans_owned_scratch_without_echoing_details(self):
        seen = []
        def timeout(_command, **options):
            seen.append(options["cwd"])
            raise subprocess.TimeoutExpired("private-detail", 5)
        with tempfile.TemporaryDirectory() as root, patch.object(
            lab, "SCRATCH_ROOT", Path(root)
        ), patch.object(lab.subprocess, "run", side_effect=timeout):
            result = lab._child_trial()
            self.assertEqual(result["outcome"], "timeout")
            self.assertEqual(result["cleanup"], "scratch_path_absent")
            self.assertTrue(seen and not seen[0].exists())
            self.assertNotIn("private-detail", json.dumps(result))

    def test_scratch_root_is_fixed_independent_of_environment(self):
        with tempfile.TemporaryDirectory() as root:
            pinned, alternative = (Path(root) / name for name in ("pinned", "alternative"))
            pinned.mkdir()
            alternative.mkdir()
            def fixed(path):
                self.assertEqual(path.parent, pinned)
                return lab._result("child_failed")
            with patch.object(lab, "SCRATCH_ROOT", pinned), patch.object(
                tempfile, "tempdir", str(alternative)
            ), patch.dict(os.environ, {"TMPDIR": str(alternative), "TEMP": str(alternative)}), patch.object(
                lab, "_run_fixed", side_effect=fixed
            ):
                result = lab._child_trial()
            self.assertEqual(result["cleanup"], "scratch_path_absent")
            self.assertFalse(any(pinned.iterdir()))
            self.assertFalse(any(alternative.iterdir()))

    def test_pass_requires_expected_denial_independent_integrity_and_cleanup(self):
        good = dict(_child(), parent_fixture_verified=True, cleanup="scratch_path_absent")
        for child, status in (
            (good, "negative_control_observed_for_review"),
            (dict(good, parent_fixture_verified=False), "not_ready"),
            (dict(good, cleanup="scratch_path_remains"), "not_ready"),
            (dict(good, cleanup="unavailable"), "not_ready"),
            (dict(good, outcome="different_write_error"), "not_ready"),
        ):
            with self.subTest(status=status), patch.object(lab.sys, "platform", "linux"), patch.object(
                lab.os, "geteuid", return_value=1000, create=True
            ), patch.object(lab, "_child_trial", return_value=child):
                receipt = lab.probe()
            self.assertEqual(receipt["status"], status)
            self.assertFalse(receipt["launch_authorized"])
            self.assertFalse(receipt["guest_isolation_verified"])
            self.assertFalse(receipt["source_authenticated"])

    def test_actual_cli_is_bounded_and_fail_closed(self):
        command = [sys.executable, "-B", "-m", "purposeguard.lab_file_limit"]
        for args in ([], ["private-argument"]):
            with self.subTest(args=args):
                run = subprocess.run(command + args, capture_output=True, timeout=15)
                self.assertEqual(len(run.stdout.splitlines()), 1)
                self.assertLessEqual(len(run.stdout), 4096)
                self.assertEqual(run.stderr, b"")
                self.assertNotIn(b"private-argument", run.stdout)
                envelope = json.loads(run.stdout)
                receipt = envelope["receipt"]
                digest = hashlib.sha256(json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode("ascii")).hexdigest()
                self.assertEqual(envelope["receipt_sha256"], digest)
                self.assertFalse(receipt["launch_authorized"])
                self.assertFalse(receipt["guest_isolation_verified"])
                self.assertFalse(receipt["source_authenticated"])
                if args:
                    self.assertEqual(receipt["reason"], "unsupported_arguments")
                elif sys.platform != "linux":
                    self.assertEqual(receipt["reason"], "unsupported_platform")
                elif os.geteuid() == 0:
                    self.assertEqual(receipt["reason"], "nonroot_required")
                else:
                    # Actual fixed Linux operation; execute no other workload.
                    child = receipt["fixed_child"]
                    self.assertEqual(receipt["status"], "negative_control_observed_for_review")
                    self.assertEqual(child["outcome"], "expected_efbig")
                    self.assertTrue(child["parent_fixture_verified"])
                    self.assertEqual(child["effective_rlimits"]["file_size_bytes"], 4096)
                    self.assertEqual(child["cleanup"], "scratch_path_absent")
                    self.assertEqual(run.returncode, 0)
                    continue
                self.assertEqual(receipt["status"], "not_ready")
                self.assertEqual(receipt["fixed_child"]["outcome"], "not_started")
                self.assertEqual(run.returncode, 2)


if __name__ == "__main__":
    unittest.main()

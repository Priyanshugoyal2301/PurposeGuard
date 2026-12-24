"""Verify offline receipt handling with fabricated fixed-probe records."""
import hashlib
import io
import json
import subprocess
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from types import SimpleNamespace
from unittest.mock import Mock, patch

from purposeguard import lab_probe, lab_receipt


GOOD_OBSERVATIONS = {
    "proc_interfaces": "loopback_only",
    "proc_ipv4_routes": "no_rows_observed",
    "proc_ipv6_routes": "loopback_rows_only",
    "proc_selected_share_filesystems": "no_selected_share_observed",
    "fixed_null_device_metadata": "expected_character_device",
}


def _ready():
    return lab_probe._receipt("complete_local_checks", dict(GOOD_OBSERVATIONS), {
        "status": "completed",
        "effective_rlimits": {
            "cpu_seconds": 2, "address_space_bytes": 134217728, "file_size_bytes": 4096, "open_files": 32,
        },
        "fixture_round_trip": True, "verified_fixture_bytes": 37, "cleanup": "scratch_path_absent",
    })


def _wire(receipt, digest=None):
    def canonical(value):
        return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")
    digest = hashlib.sha256(canonical(receipt)).hexdigest() if digest is None else digest
    return canonical({"receipt": receipt, "receipt_sha256": digest}) + b"\n"


class LabReceiptTests(unittest.TestCase):
    def expect(self, data, status):
        result = lab_receipt.validate_receipt(data)
        self.assertEqual(result["status"], status)
        self.assertIs(result["receipt_valid"], status != "invalid_receipt")
        self.assertFalse(result["launch_authorized"])
        self.assertFalse(result["guest_isolation_verified"])
        self.assertFalse(result["source_authenticated"])
        self.assertIn("unbound to a run", result["scope"])
        if status == "invalid_receipt":
            self.assertIsNone(result["receipt_sha256"])
            self.assertIsNone(result["receipt_reason"])
        return result

    def test_complete_valid_for_review_without_running_probe(self):
        with patch.object(lab_probe, "probe", side_effect=AssertionError("must not run")), patch.object(
            lab_probe, "_child_trial", side_effect=AssertionError("must not run")
        ):
            result = self.expect(_wire(_ready()), "valid_for_review_only")
        self.assertEqual(result["receipt_reason"], "complete_local_checks")
        self.assertEqual(len(result["receipt_sha256"]), 64)

    def test_completed_fixture_and_child_readback_must_fit_reported_limits(self):
        limits = dict(_ready()["fixed_child"]["effective_rlimits"], file_size_bytes=100)
        # The length is stable for these three-digit values.
        minimum = len((json.dumps({"effective_rlimits": limits}, sort_keys=True) + "\n").encode("ascii"))
        for limit, status in ((36, "invalid_receipt"), (37, "invalid_receipt"),
                              (minimum - 1, "invalid_receipt"), (minimum, "valid_for_review_only")):
            with self.subTest(limit=limit):
                receipt = _ready()
                receipt["fixed_child"]["effective_rlimits"]["file_size_bytes"] = limit
                self.expect(_wire(receipt), status)

    def test_completed_fixture_requires_a_spare_file_descriptor(self):
        for limit, status in ((3, "invalid_receipt"), (4, "valid_for_review_only")):
            with self.subTest(limit=limit):
                receipt = _ready()
                receipt["fixed_child"]["effective_rlimits"]["open_files"] = limit
                self.expect(_wire(receipt), status)

    def test_valid_not_ready_states(self):
        observations = dict(GOOD_OBSERVATIONS, proc_ipv6_routes="unavailable")
        complete_child = _ready()["fixed_child"]
        completed_incomplete = lab_probe._receipt("local_checks_incomplete", observations, complete_child)
        for reason in ("unsupported_platform", "unsupported_arguments"):
            self.expect(_wire(lab_probe._receipt(reason)), "valid_not_ready")
        self.expect(_wire(completed_incomplete), "valid_not_ready")
        for child in (
            dict(complete_child, cleanup="scratch_path_remains"),
            dict(complete_child, status="failed", fixture_round_trip=False, verified_fixture_bytes=None),
            dict(complete_child, status="timeout", effective_rlimits=None, fixture_round_trip=None,
                 verified_fixture_bytes=None),
            dict(complete_child, status="failed", effective_rlimits=None, fixture_round_trip=None,
                 verified_fixture_bytes=None, cleanup="not_started"),
        ):
            self.expect(_wire(lab_probe._receipt("local_checks_incomplete", GOOD_OBSERVATIONS, child)),
                        "valid_not_ready")

    def test_digest_and_byte_bounds(self):
        good = _wire(_ready())
        maximum = good.ljust(lab_receipt.MAX_RECEIPT_BYTES, b" ")
        self.expect(maximum, "valid_for_review_only")
        self.expect(maximum + b" ", "invalid_receipt")
        self.expect(_wire(_ready(), "0" * 64), "invalid_receipt")
        self.expect(_wire(_ready(), "G" * 64), "invalid_receipt")
        self.expect(_wire(_ready(), "0" * 63), "invalid_receipt")

    def test_unknown_missing_fields_and_numeric_types_rejected_with_right_digest(self):
        for group, key, value in (
            ("receipt", "run_id", "private-manifest"),
            ("receipt", "fixture_id", "private-identifier"),
            ("receipt", "launch_authorized", 0),
            ("receipt", "guest_isolation_verified", True),
            ("fixed_child", "verified_fixture_bytes", 37.0),
            ("effective_rlimits", "cpu_seconds", True),
            ("effective_rlimits", "open_files", 33),
            ("configured_local_bounds", "parent_wall_timeout_seconds", 5.0),
            ("local_observations", "proc_interfaces", "/private-source"),
        ):
            with self.subTest(group=group, key=key):
                receipt = _ready()
                target = (receipt if group == "receipt" else receipt["fixed_child"][group]
                          if group == "effective_rlimits" else receipt[group])
                target[key] = value
                result = self.expect(_wire(receipt), "invalid_receipt")
                self.assertNotIn("private", json.dumps(result))
        for group, name in (("receipt", "unverified"), ("fixed_child", "cleanup"),
                            ("local_observations", "proc_interfaces")):
            receipt = _ready()
            del (receipt if group == "receipt" else receipt[group])[name]
            self.expect(_wire(receipt), "invalid_receipt")
        self.expect(b'{"receipt":{},"receipt_sha256":"","extra":null}', "invalid_receipt")

    def test_contradictions_are_rejected_even_if_rechecksummed(self):
        for group, key, value in (
            ("receipt", "reason", "unsupported_arguments"),
            ("receipt", "status", "not_ready"),
            ("local_observations", "proc_ipv4_routes", "nonloopback_rows_observed"),
            ("fixed_child", "cleanup", "scratch_path_remains"),
            ("fixed_child", "cleanup", "not_started"),
            ("fixed_child", "fixture_round_trip", False),
            ("fixed_child", "verified_fixture_bytes", 36),
            ("fixed_child", "status", "timeout"),
        ):
            with self.subTest(group=group, key=key):
                receipt = _ready()
                (receipt if group == "receipt" else receipt[group])[key] = value
                self.expect(_wire(receipt), "invalid_receipt")
        child = dict(_ready()["fixed_child"], status="timeout", effective_rlimits=None,
                     fixture_round_trip=None, verified_fixture_bytes=None, cleanup="not_started")
        self.expect(_wire(lab_probe._receipt("local_checks_incomplete", GOOD_OBSERVATIONS, child)),
                    "invalid_receipt")

    def test_malformed_encoding_duplicate_keys_nonfinite_and_trailing_data(self):
        good = _wire(_ready())
        duplicates = (
            good.replace(b'"receipt_sha256":', b'"receipt_sha256":"duplicate","receipt_sha256":', 1),
            good.replace(b'"status":', b'"status":"duplicate","status":', 1),
            good.replace(b'"cpu_seconds":2', b'"cpu_seconds":2,"cpu_seconds":2', 1),
        )
        for data in (*duplicates, b"", b"\xff", b"\xef\xbb\xbf"+good, good+b"{}",
                     b"["*1500+b"]"*1500, b'{"receipt":NaN}', b'{"receipt":1e999}'):
            self.expect(data, "invalid_receipt")

    def test_cli_unavailable_or_failing_binary_stdin_is_redacted(self):
        closed = Mock(closed=True)
        value_error = Mock(closed=False)
        value_error.read.side_effect = ValueError("private-read-detail")
        os_error = Mock(closed=False)
        os_error.read.side_effect = OSError("private-read-detail")
        for stdin in (
            None, io.StringIO("not a binary stream"),
            SimpleNamespace(buffer=closed), SimpleNamespace(buffer=value_error),
            SimpleNamespace(buffer=os_error),
        ):
            with self.subTest(stdin_type=type(stdin)):
                stdout, stderr = io.StringIO(), io.StringIO()
                with patch.object(sys, "stdin", stdin), redirect_stdout(stdout), redirect_stderr(stderr):
                    self.assertEqual(lab_receipt.main([]), 2)
                self.assertEqual(json.loads(stdout.getvalue()), lab_receipt.validate_receipt(b""))
                self.assertEqual(stderr.getvalue(), "")
        closed.read.assert_not_called()
        value_error.read.assert_called_once_with(lab_receipt.MAX_RECEIPT_BYTES + 1)
        os_error.read.assert_called_once_with(lab_receipt.MAX_RECEIPT_BYTES + 1)

    def test_actual_stdin_cli_redacts_and_distinguishes_result_codes(self):
        command = [sys.executable, "-B", "-m", "purposeguard.lab_receipt"]
        maximum = _wire(_ready()).ljust(lab_receipt.MAX_RECEIPT_BYTES, b" ")
        cases = [
            (_wire(_ready()), [], 0, "valid_for_review_only"),
            (maximum, [], 0, "valid_for_review_only"),
            (maximum + b" ", [], 2, "invalid_receipt"),
            (_wire(lab_probe._receipt("unsupported_platform")), [], 1, "valid_not_ready"),
            (b'{"private-value":true}', [], 2, "invalid_receipt"),
            (_wire(_ready()), ["private-path-or-argument"], 2, "invalid_receipt"),
        ]
        for data, args, status, label in cases:
            run = subprocess.run(command + args, input=data, capture_output=True, timeout=15)
            out = json.loads(run.stdout)
            self.assertEqual((run.returncode, out["status"]), (status, label))
            self.assertFalse(out["launch_authorized"])
            self.assertFalse(run.stderr)
            self.assertNotIn(b"private", run.stdout)
            self.assertEqual(len(run.stdout.splitlines()), 1)

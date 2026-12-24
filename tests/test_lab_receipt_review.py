"""Offline review-record comparisons with constructed records, not actual runs."""
import hashlib
import json
import subprocess
import sys
import unittest
from unittest.mock import patch

from purposeguard import lab_fd_limit, lab_file_limit, lab_probe, lab_receipt_review as review, lab_timeout


def _json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


def _pair(receipt, trial):
    digest = hashlib.sha256(_json(receipt)).hexdigest()
    record = {"schema_version": "1.0", "trial": trial, "expected_receipt_sha256": digest}
    return _json(record), _json({"receipt": receipt, "receipt_sha256": digest})


def _positive():
    obs = dict(proc_interfaces="loopback_only", proc_ipv4_routes="no_rows_observed",
               proc_ipv6_routes="loopback_rows_only", proc_selected_share_filesystems="no_selected_share_observed",
               fixed_null_device_metadata="expected_character_device")
    child = dict(status="completed", effective_rlimits={k: v for k, (_, v) in lab_probe.LIMITS.items()},
                 fixture_round_trip=True, verified_fixture_bytes=37, cleanup="scratch_path_absent")
    return _pair(lab_probe._receipt("complete_local_checks", obs, child), "round_trip")


def _negative():
    child = dict(outcome="expected_efbig", effective_rlimits={k: v for k, (_, v) in lab_file_limit.LIMITS.items()},
                 parent_fixture_verified=True, cleanup="scratch_path_absent")
    return _pair(lab_file_limit._receipt("expected_denial_observed", child), "file_size_limit")


def _descriptor():
    # An inert reported outcome. Do not launch a child to exercise review routing.
    child = dict(outcome="expected_emfile_and_recovery",
                 effective_rlimits=dict(open_files=8, cpu_seconds=2, address_space_bytes=134217728,
                                        file_size_bytes=4096),
                 parent_fixture_verified=True, cleanup="scratch_path_absent")
    return _pair(lab_fd_limit._receipt("expected_denial_observed", child), "file_descriptor_limit")


def _timeout():
    # Reported values only. No sleeping process, signal, or filesystem is needed.
    child = dict(outcome="ready_only_reaped_sigkill",
                 effective_rlimits=dict(open_files=32, cpu_seconds=2, address_space_bytes=134217728,
                                        file_size_bytes=4096),
                 cleanup="scratch_path_absent")
    return _pair(lab_timeout._receipt("expected_timeout_observed", child), "wall_timeout")


class ReviewTests(unittest.TestCase):
    def check_result(self, outcome, status):
        self.assertEqual(outcome["status"], status)
        for key in ("source_authenticated", "freshness_verified", "run_bound",
                    "guest_isolation_verified", "launch_authorized"):
            self.assertIs(outcome[key], False)
        self.assertNotIn("private-value", _json(outcome).decode())
        self.assertNotIn("receipt_sha256", outcome)
        self.assertIn("different runs can match", outcome["scope"])

    def test_all_known_formats_match_without_observation_or_execution(self):
        with patch.object(lab_probe, "probe", side_effect=AssertionError), patch.object(
                lab_file_limit, "probe", side_effect=AssertionError), patch.object(
                lab_fd_limit, "probe", side_effect=AssertionError), patch.object(
                lab_timeout, "probe", side_effect=AssertionError):
            for record, receipt in (_positive(), _negative(), _descriptor(), _timeout()):
                self.check_result(review.compare_receipt(receipt, record), "matches_record_for_review_only")
                self.assertEqual(review.compare_receipt(receipt, record),
                                 review.compare_receipt(receipt + b" ", record))

    def test_rejects_all_cross_trial_substitutions_even_when_supplied_digest_matches(self):
        for record, receipt in (_positive(), _negative(), _descriptor(), _timeout()):
            actual = json.loads(record)
            for trial in ("round_trip", "file_size_limit", "file_descriptor_limit", "wall_timeout"):
                if trial != actual["trial"]:
                    with self.subTest(source=actual["trial"], selected=trial):
                        self.check_result(review.compare_receipt(receipt, _json(dict(actual, trial=trial))),
                                          "invalid_receipt")

    def test_not_ready_is_not_promoted(self):
        for record, receipt in (_pair(lab_probe._receipt("unsupported_platform"), "round_trip"),
                                _pair(lab_file_limit._receipt("nonroot_required"), "file_size_limit"),
                                _pair(lab_fd_limit._receipt("nonroot_required"), "file_descriptor_limit"),
                                _pair(lab_timeout._receipt("nonroot_required"), "wall_timeout")):
            self.check_result(review.compare_receipt(receipt, record), "matches_record_not_ready")

    def test_existing_digest_or_correctly_rechecksummed_other_data_does_not_substitute(self):
        record, receipt = _positive()
        other_record, other_receipt = _pair(lab_probe._receipt("unsupported_platform"), "round_trip")
        self.check_result(review.compare_receipt(other_receipt, record), "checksum_mismatch")
        self.check_result(review.compare_receipt(receipt, other_record), "checksum_mismatch")
        bad_record = json.loads(record)
        bad_record["trial"] = "file_size_limit"
        self.check_result(review.compare_receipt(receipt, _json(bad_record)), "invalid_receipt")
        envelope = json.loads(receipt)
        envelope["receipt"]["launch_authorized"] = True
        self.check_result(review.compare_receipt(_json(envelope), record), "invalid_receipt")

    def test_closed_bounded_record(self):
        record, receipt = _positive()
        template = json.loads(record)
        valid_limit = record.ljust(review.MAX_RECORD_BYTES, b" ")
        self.check_result(review.compare_receipt(receipt, valid_limit), "matches_record_for_review_only")
        for raw in (b"", None, bytearray(record), b"null", b"\xff", b"[[]]", b"{", valid_limit+b" ",
                    record+b" {}", record.replace(b'"trial":', b'"trial":null,"trial":'),
                    _json(dict(template, secret="private-value")),
                    _json(dict(template, schema_version=1)), _json(dict(template, trial=[])),
                    _json(dict(template, trial="private-value")),
                    _json(dict(template, expected_receipt_sha256=False)),
                    _json(dict(template, expected_receipt_sha256="0"*65)),
                    _json(dict(template, expected_receipt_sha256="A"*64)),
                    _json({k:v for k,v in template.items() if k != "trial"})):
            with self.subTest(raw_type=type(raw)):
                self.check_result(review.compare_receipt(receipt, raw), "invalid_record")
        receipt_limit = receipt.ljust(review.MAX_RECEIPT_BYTES, b" ")
        self.check_result(review.compare_receipt(receipt_limit, record), "matches_record_for_review_only")
        for data in (b"", b"private-value", None, bytearray(receipt), receipt_limit+b" "):
            self.check_result(review.compare_receipt(data, record), "invalid_receipt")

    def test_real_two_line_stdin_cli_and_redaction(self):
        record, receipt = _negative()
        nr_record, nr_receipt = _pair(lab_probe._receipt("unsupported_platform"), "round_trip")
        fd_record, fd_receipt = _descriptor()
        to_record, to_receipt = _timeout()
        wrong_digest = _json(dict(json.loads(record), expected_receipt_sha256="0"*64))
        for raw, args, status, exit_code in (
            (record+b"\r\n"+receipt+b"\r\n", [], "matches_record_for_review_only", 0),
            (nr_record+b"\n"+nr_receipt, [], "matches_record_not_ready", 1),
            (fd_record+b"\n"+fd_receipt, [], "matches_record_for_review_only", 0),
            (to_record+b"\n"+to_receipt, [], "matches_record_for_review_only", 0),
            (wrong_digest+b"\n"+receipt, [], "checksum_mismatch", 1),
            (record+b"\n"+receipt+b"\n\n", [], "invalid_input", 2),
            (b"private-value", [], "invalid_input", 2),
            (b"x"*(review.MAX_INPUT_BYTES+1), [], "invalid_input", 2),
            (record+b"\n"+receipt, ["private-value"], "invalid_input", 2),
        ):
            run = subprocess.run([sys.executable,"-B","-m","purposeguard.lab_receipt_review",*args],
                                 input=raw, capture_output=True, timeout=15)
            self.assertEqual(run.stderr, b"")
            self.assertEqual(run.returncode, exit_code)
            self.assertEqual(len(run.stdout.splitlines()), 1)
            self.check_result(json.loads(run.stdout), status)

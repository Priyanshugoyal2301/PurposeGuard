"""Fixed receipt reader tests. No trial or guest is started here."""
import hashlib
import json
import subprocess
import sys
import unittest

from purposeguard import lab_file_limit as producer
from purposeguard import lab_file_receipt as reader


LIMITS = {"cpu_seconds": 2, "address_space_bytes": 134217728, "file_size_bytes": 4096, "open_files": 32}
PUBLIC_DENIAL_SHA = "d7a7802f626ae668a48ca3127c6c4926c41dca154af5d129af653d2f0fa3a0ac"
FLAGS = ("source_authenticated", "guest_isolation_verified", "launch_authorized")


def child(outcome="expected_efbig", verified=True, cleanup="scratch_path_absent", limits=None):
    return {"outcome": outcome, "parent_fixture_verified": verified, "cleanup": cleanup,
            "effective_rlimits": limits}


def good():
    return producer._receipt("expected_denial_observed", child(limits=LIMITS.copy()))


def wire(receipt):
    def canonical(value):
        return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")
    digest = hashlib.sha256(canonical(receipt)).hexdigest()
    return canonical({"receipt": receipt, "receipt_sha256": digest}) + b"\n"


class FileReceiptTests(unittest.TestCase):
    def assert_result(self, data, status):
        result = reader.validate_receipt(data)
        self.assertEqual(set(result), {"status", "receipt_valid", "receipt_reason", "receipt_sha256",
                                       "scope", *FLAGS})
        self.assertEqual(result["status"], status)
        self.assertIs(result["receipt_valid"], status != "invalid_receipt")
        for flag in FLAGS:
            self.assertIs(result[flag], False)
        if status == "invalid_receipt":
            self.assertIsNone(result["receipt_sha256"])
            self.assertIsNone(result["receipt_reason"])
        return result

    def test_reconstruction_matches_published_negative_control_only_for_review(self):
        # This is the canonical public field reconstruction, not a new guest observation.
        data = wire(good())
        self.assertEqual(len(data), 1242)
        result = self.assert_result(data, "valid_for_review_only")
        self.assertEqual(result["receipt_sha256"], PUBLIC_DENIAL_SHA)
        self.assertEqual(result["receipt_reason"], "expected_denial_observed")
        self.assertEqual(result, reader.validate_receipt(data))

    def test_claimed_fixture_io_requires_a_spare_file_descriptor(self):
        for limit in (3, 4):
            for outcome, reason in (("expected_efbig", "expected_denial_observed"),
                                    ("initial_write_incomplete", "local_checks_incomplete")):
                with self.subTest(limit=limit, outcome=outcome):
                    c = child(outcome=outcome, verified=True if outcome == "expected_efbig" else None,
                              limits=dict(LIMITS, open_files=limit))
                    expected = "valid_for_review_only" if outcome == "expected_efbig" else "valid_not_ready"
                    self.assert_result(wire(producer._receipt(reason, c)),
                                       expected if limit == 4 else "invalid_receipt")

    def test_preflight_states_cannot_include_trial_evidence(self):
        for reason in ("unsupported_platform", "unsupported_arguments", "nonroot_required"):
            self.assert_result(wire(producer._receipt(reason)), "valid_not_ready")
            self.assert_result(wire(producer._receipt(reason, child(limits=LIMITS))), "invalid_receipt")

    def test_not_ready_requires_a_consistent_child_state(self):
        complete_bounds = ["initial_write_incomplete", "different_write_error", "append_not_denied",
                           "file_size_changed"]
        cases = [child(k, None, limits=LIMITS) for k in complete_bounds]
        cases += [child(k, None) for k in ("inherited_file_limit_lower", "invalid_child_receipt",
                                           "timeout", "local_trial_failed", "child_failed")]
        cases += [child("local_trial_failed", None, "not_started"), child(verified=False, limits=LIMITS),
                  child(cleanup="scratch_path_remains", limits=LIMITS),
                  child(cleanup="unavailable", limits=LIMITS)]
        for value in cases:
            with self.subTest(value=value):
                self.assert_result(wire(producer._receipt("local_checks_incomplete", value)),
                                   "valid_not_ready")
                self.assert_result(wire(producer._receipt("expected_denial_observed", value)),
                                   "invalid_receipt")
        lower = good()
        lower["fixed_child"]["effective_rlimits"]["cpu_seconds"] = 1
        self.assert_result(wire(lower), "valid_for_review_only")

    def test_inconsistent_children_rejected_even_with_new_checksum(self):
        cases = [child(limits=None), child(verified=None, limits=LIMITS),
                 child(verified=1, limits=LIMITS), child(verified=0, limits=LIMITS),
                 child("timeout", None, "not_started"), child("inherited_file_limit_lower", None, limits=LIMITS),
                 child("file_size_changed", False, limits=LIMITS), child("child_failed", False),
                 child("local_trial_failed", None, limits=LIMITS), child("invalid_child_receipt", None, "bad"),
                 child("not_started", None), child(["unknown"], None), child(cleanup=[], limits=LIMITS),
                 child(limits=dict(LIMITS, file_size_bytes=4095)),
                 child(limits=dict(LIMITS, open_files=True)), child(limits=dict(LIMITS, open_files=33)),
                 child(limits=dict(LIMITS, cpu_seconds=0)), child(limits=dict(LIMITS, extra=1))]
        for value in cases:
            for reason in ("local_checks_incomplete", "expected_denial_observed"):
                with self.subTest(value=value, reason=reason):
                    self.assert_result(wire(producer._receipt(reason, value)), "invalid_receipt")
        self.assert_result(wire(producer._receipt("local_checks_incomplete", good()["fixed_child"])),
                           "invalid_receipt")

    def test_static_shapes_and_trust_flags_are_exact(self):
        for field in good():
            value = good()
            del value[field]
            self.assert_result(wire(value), "invalid_receipt")
        for key, bad in (("schema_version", 1), ("control", "different_control"),
                         ("scope", "different_scope"), ("status", "not_ready"),
                         ("reason", []), ("reason", "unknown"), ("fixed_child", []),
                         ("launch_authorized", 0), ("guest_isolation_verified", True),
                         ("source_authenticated", None), ("private_marker", "untrusted")):
            self.assert_result(wire(dict(good(), **{key: bad})), "invalid_receipt")
        value = good()
        value["configured_local_bounds"]["attempted_append_bytes"] = True
        self.assert_result(wire(value), "invalid_receipt")
        for mutate in (lambda c: c.update(private_marker=1), lambda c: c.pop("cleanup")):
            value = good()
            mutate(value["fixed_child"])
            self.assert_result(wire(value), "invalid_receipt")
        from purposeguard import lab_probe
        self.assert_result(wire(lab_probe._receipt("unsupported_platform")), "invalid_receipt")

    def test_parser_bounds_duplicates_and_digest(self):
        data = wire(good())
        malformed = [data.decode(), None, b"", b"\xff", b"null", b"[]", b"{}",
                     data.ljust(reader.MAX_RECEIPT_BYTES + 1), data + b"{}",
                     data.replace(b'"receipt":', b'"receipt":{},"receipt":', 1),
                     data.replace(b'"cleanup":', b'"cleanup":null,"cleanup":', 1),
                     data.replace(b'"cpu_seconds":2', b'"cpu_seconds":2.0', 1),
                     data.replace(b'"cpu_seconds":2', b'"cpu_seconds":NaN', 1),
                     data.replace(PUBLIC_DENIAL_SHA.encode(), b"0" * 64),
                     b"[" * 1500 + b"]" * 1500, wire(None), wire([])]
        for i, raw in enumerate(malformed):
            with self.subTest(i=i):
                self.assert_result(raw, "invalid_receipt")
        self.assert_result(data.ljust(reader.MAX_RECEIPT_BYTES), "valid_for_review_only")

    def test_stdin_cli_reports_exit_status_and_never_echoes_extra_arguments(self):
        command = [sys.executable, "-B", "-m", "purposeguard.lab_file_receipt"]
        for data, args, code, status in (
            (wire(good()), [], 0, "valid_for_review_only"),
            (wire(producer._receipt("nonroot_required")), [], 1, "valid_not_ready"),
            (wire(good()), ["private-marker"], 2, "invalid_receipt"),
            (b"private-marker", [], 2, "invalid_receipt"),
            (wire(good()).ljust(reader.MAX_RECEIPT_BYTES + 1), [], 2, "invalid_receipt"),
        ):
            run = subprocess.run(command + args, input=data, capture_output=True, timeout=10)
            self.assertEqual(run.returncode, code)
            self.assertEqual(run.stderr, b"")
            self.assertEqual(len(run.stdout.splitlines()), 1)
            self.assertNotIn(b"private-marker", run.stdout)
            self.assertEqual(json.loads(run.stdout)["status"], status)

"""All receipts here are constructed data. No child, resource trial or guest runs."""
import hashlib
import json
import subprocess
import sys
import unittest
from itertools import product

from purposeguard import lab_fd_limit as producer
from purposeguard import lab_fd_receipt as reader


LIMITS = {"cpu_seconds": 2, "address_space_bytes": 134217728, "file_size_bytes": 4096, "open_files": 8}
EXPECTED = "expected_denial_observed"
PARTIAL = "local_checks_incomplete"
DENIAL = "expected_emfile_and_recovery"
ABSENT = "scratch_path_absent"
FLAGS = ("source_authenticated", "launch_authorized", "guest_isolation_verified")


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


def wire(receipt):
    digest = hashlib.sha256(canonical(receipt)).hexdigest()
    return canonical({"receipt": receipt, "receipt_sha256": digest})


def claim(reason=EXPECTED, outcome=DENIAL, limits=LIMITS, verified=True, cleanup=ABSENT):
    return producer._receipt(reason, {"outcome": outcome, "effective_rlimits": limits,
                                      "parent_fixture_verified": verified, "cleanup": cleanup})


class DescriptorReceiptTests(unittest.TestCase):
    def check(self, data, expected):
        got = reader.validate_receipt(data)
        self.assertEqual(set(got), {"status", "scope", "receipt_sha256", "receipt_valid",
                                    "receipt_reason", *FLAGS})
        self.assertEqual(got["status"], expected)
        self.assertIs(got["receipt_valid"], expected != "invalid_receipt")
        for flag in FLAGS:
            self.assertIs(got[flag], False)
        if expected == "invalid_receipt":
            self.assertIsNone(got["receipt_reason"])
            self.assertIsNone(got["receipt_sha256"])
        return got

    def test_complete_synthetic_receipt_is_for_review_only(self):
        receipt = claim()
        self.assertEqual(receipt["control"], "fixed_readonly_fd_limit")
        self.assertEqual(receipt["configured_local_bounds"], {
            "requested_child_rlimits": LIMITS, "fixture_bytes": 9, "expected_fixture_opens": 5,
            "parent_wall_timeout_seconds": 5, "parent_receipt_parse_bytes": 1024})
        data = wire(receipt)
        got = self.check(data, "valid_for_review_only")
        self.assertEqual(got["receipt_sha256"], hashlib.sha256(canonical(receipt)).hexdigest())
        self.assertEqual(got["receipt_reason"], EXPECTED)
        self.assertEqual(got, self.check(json.dumps(json.loads(data), indent=2).encode("ascii"),
                                         "valid_for_review_only"))

    def test_denial_needs_parent_recheck_and_absent_scratch(self):
        for verified, cleanup in product((True, False), (ABSENT, "scratch_path_remains", "unavailable")):
            ready = verified and cleanup == ABSENT
            for reason in (EXPECTED, PARTIAL):
                with self.subTest(verified=verified, cleanup=cleanup, reason=reason):
                    expected = "invalid_receipt"
                    if ready == (reason == EXPECTED):
                        expected = "valid_for_review_only" if ready else "valid_not_ready"
                    self.check(wire(claim(reason, verified=verified, cleanup=cleanup)), expected)
        for value in (0, 1, None, "true"):
            self.check(wire(claim(verified=value)), "invalid_receipt")
        for value in ("not_started", [], {}):
            self.check(wire(claim(PARTIAL, cleanup=value)), "invalid_receipt")

    def test_reported_denial_requires_exact_readbacks_and_closed_control_fields(self):
        for key, exact in LIMITS.items():
            for bad in (exact - 1, exact + 1, False, None):
                with self.subTest(key=key, bad=bad):
                    self.check(wire(claim(limits={**LIMITS, key: bad})), "invalid_receipt")
        for limits in (None, [], {}, {"open_files": 8}, {**LIMITS, "extra": 1}):
            self.check(wire(claim(limits=limits)), "invalid_receipt")
        for outcome in ("expected_emfile", "no_recovery", "not_started", [], None):
            self.check(wire(claim(PARTIAL, outcome, limits=None, verified=None)), "invalid_receipt")

    def test_failure_states_never_carry_evidence(self):
        for outcome in ("inherited_limit_lower", "control_not_observed", "child_failed", "timeout",
                        "invalid_child_receipt", "local_trial_failed"):
            for cleanup in ("not_started", ABSENT, "scratch_path_remains", "unavailable"):
                with self.subTest(outcome=outcome, cleanup=cleanup):
                    valid = cleanup != "not_started" or outcome == "local_trial_failed"
                    self.check(wire(claim(PARTIAL, outcome, None, None, cleanup)),
                               "valid_not_ready" if valid else "invalid_receipt")
                    self.check(wire(claim(EXPECTED, outcome, None, None, cleanup)), "invalid_receipt")
            for limits, verified in ((LIMITS, None), (None, False), (None, True)):
                self.check(wire(claim(PARTIAL, outcome, limits, verified)), "invalid_receipt")

    def test_preflight_and_other_control_receipts(self):
        for reason in ("unsupported_arguments", "unsupported_platform", "nonroot_required"):
            self.check(wire(producer._receipt(reason)), "valid_not_ready")
            self.check(wire(claim(reason)), "invalid_receipt")
        self.check(wire(producer._receipt(PARTIAL)), "invalid_receipt")
        from purposeguard import lab_file_limit, lab_probe
        for other in (lab_file_limit, lab_probe):
            self.check(wire(other._receipt("unsupported_platform")), "invalid_receipt")

    def test_fresh_digests_do_not_bless_modifications(self):
        for key, value in (("control", "fixed_regular_file_size"), ("status", "not_ready"),
                           ("scope", "private-marker"), ("reason", {}), ("schema_version", 1),
                           ("receipt_note", "unexpected"), ("fixed_child", [])):
            self.check(wire({**claim(), key: value}), "invalid_receipt")
        for key in FLAGS:
            for value in (True, 0, None):
                self.check(wire({**claim(), key: value}), "invalid_receipt")
        for key in claim():
            receipt = claim()
            del receipt[key]
            self.check(wire(receipt), "invalid_receipt")
        for key in ("fixed_child", "configured_local_bounds"):
            receipt = claim()
            receipt[key]["extra"] = 0
            self.check(wire(receipt), "invalid_receipt")
            del receipt[key]["extra"]
            receipt[key].pop(next(iter(receipt[key])))
            self.check(wire(receipt), "invalid_receipt")

    def test_byte_and_json_boundaries(self):
        data = wire(claim())
        self.check(data.ljust(reader.MAX_RECEIPT_BYTES), "valid_for_review_only")
        for raw in (data.ljust(reader.MAX_RECEIPT_BYTES + 1), data.decode(), bytearray(data), b"\xff",
                    b"", data + b"{}", b"{} ", wire(None), wire([]),
                    data.replace(b'"receipt":', b'"receipt":{},"receipt":', 1),
                    data.replace(b'"outcome":', b'"outcome":[],"outcome":', 1),
                    data.replace(b'"open_files":8', b'"open_files":8.0', 1),
                    data.replace(b'"open_files":8', b'"open_files":Infinity', 1),
                    b"[" * 1600 + b"]" * 1600):
            self.check(raw, "invalid_receipt")
        env = json.loads(data)
        for digest in ("0" * 64, env["receipt_sha256"].upper(), None, "private-marker"):
            self.check(canonical({**env, "receipt_sha256": digest}), "invalid_receipt")
        self.check(canonical({**env, "extra": False}), "invalid_receipt")

    def test_stdin_cli_exits_and_redacts(self):
        cmd = [sys.executable, "-B", "-m", "purposeguard.lab_fd_receipt"]
        for args, data, rc, status in (
            ([], wire(claim()), 0, "valid_for_review_only"),
            ([], wire(producer._receipt("unsupported_platform")), 1, "valid_not_ready"),
            (["private-marker"], wire(claim()), 2, "invalid_receipt"),
            ([], b"private-marker", 2, "invalid_receipt"),
            ([], wire(claim()).ljust(reader.MAX_RECEIPT_BYTES + 1), 2, "invalid_receipt"),
        ):
            with self.subTest(args=args, rc=rc):
                run = subprocess.run(cmd + args, input=data, capture_output=True, timeout=10)
                self.assertEqual(run.returncode, rc)
                self.assertEqual(run.stderr, b"")
                self.assertNotIn(b"private-marker", run.stdout)
                self.assertEqual(len(run.stdout.splitlines()), 1)
                self.assertEqual(json.loads(run.stdout)["status"], status)

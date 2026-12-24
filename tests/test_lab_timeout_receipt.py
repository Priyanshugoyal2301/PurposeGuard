"""Synthetic receipt bytes only. No workflow, signal, guest, or timeout probe is run."""
import hashlib
import json
import subprocess
import sys
import unittest
from unittest.mock import patch

from purposeguard import lab_timeout as producer
from purposeguard import lab_timeout_receipt as reader

LIMITS = {"cpu_seconds": 2, "address_space_bytes": 134217728, "file_size_bytes": 4096, "open_files": 32}
READY = "ready_only_reaped_sigkill"
OBSERVED = "expected_timeout_observed"
PARTIAL = "local_checks_incomplete"
ABSENT = "scratch_path_absent"
FLAGS = {"source_authenticated", "guest_isolation_verified", "launch_authorized"}


def canonical(obj):
    return json.dumps(obj, separators=(",", ":"), sort_keys=True).encode("ascii")


def wire(receipt):
    return canonical({"receipt": receipt, "receipt_sha256": hashlib.sha256(canonical(receipt)).hexdigest()})


def claim(reason=OBSERVED, outcome=READY, limits=LIMITS, cleanup=ABSENT):
    return producer._receipt(reason, {"outcome": outcome, "effective_rlimits": limits, "cleanup": cleanup})


class TimeoutReceiptTests(unittest.TestCase):
    def check(self, data, status):
        got = reader.validate_receipt(data)
        self.assertEqual(set(got), {"status", "receipt_valid", "receipt_reason", "receipt_sha256", "scope"} | FLAGS)
        self.assertEqual(got["status"], status)
        self.assertIs(got["receipt_valid"], status != "invalid_receipt")
        for key in FLAGS:
            self.assertIs(got[key], False)
        if status == "invalid_receipt":
            self.assertIsNone(got["receipt_reason"])
            self.assertIsNone(got["receipt_sha256"])
        return got

    def test_ready_only_exact_reap_is_a_claim_not_authentication(self):
        r = claim()
        self.assertEqual(r["control"], "fixed_sleeping_child_timeout")
        self.assertEqual(r["configured_local_bounds"], {
            "parent_wall_timeout_seconds": 1, "child_sleep_seconds": 3, "parent_reap_timeout_seconds": 2,
            "requested_child_rlimits": LIMITS, "parent_capture_parse_bytes": 1024,
            "parent_ready_timeout_seconds": 1, "parent_ready_max_checks": 21,
            "parent_ready_poll_interval_ms": 50})
        data = wire(r)
        with patch.object(producer, "probe", side_effect=AssertionError("never run a probe")):
            result = self.check(data, "valid_for_review_only")
            self.assertEqual(result, self.check(json.dumps(json.loads(data), indent=2).encode("ascii"),
                                                "valid_for_review_only"))
        self.assertEqual(result["receipt_reason"], OBSERVED)
        self.assertEqual(result["receipt_sha256"], hashlib.sha256(canonical(r)).hexdigest())

    def test_exact_cleanup_required_for_promotion(self):
        for cleanup in (ABSENT, "scratch_path_remains", "unavailable", "not_started", {}, 0):
            for reason in (OBSERVED, PARTIAL):
                expected = "invalid_receipt"
                if cleanup == ABSENT and reason == OBSERVED:
                    expected = "valid_for_review_only"
                elif cleanup in ("scratch_path_remains", "unavailable") and reason == PARTIAL:
                    expected = "valid_not_ready"
                self.check(wire(claim(reason, cleanup=cleanup)), expected)

    def test_failures_are_never_success_and_carry_no_readbacks(self):
        for outcome in ("completed_before_deadline", "termination_unconfirmed", "invalid_capture", "local_trial_failed"):
            for cleanup in (ABSENT, "scratch_path_remains", "unavailable", "not_started"):
                valid = cleanup != "not_started" or outcome == "local_trial_failed"
                self.check(wire(claim(PARTIAL, outcome, None, cleanup)), "valid_not_ready" if valid else "invalid_receipt")
                self.check(wire(claim(OBSERVED, outcome, None, cleanup)), "invalid_receipt")
            self.check(wire(claim(PARTIAL, outcome)), "invalid_receipt")
        for outcome in ("timeout", "killed", "ready_only", "complete", "not_started", [], {}, 0):
            self.check(wire(claim(PARTIAL, outcome, None)), "invalid_receipt")

    def test_prechecks_and_wrong_trial(self):
        for reason in ("unsupported_platform", "unsupported_arguments", "nonroot_required"):
            self.check(wire(producer._receipt(reason)), "valid_not_ready")
            self.check(wire(claim(reason)), "invalid_receipt")
        self.check(wire(producer._receipt(PARTIAL)), "invalid_receipt")
        from purposeguard import lab_fd_limit, lab_file_limit, lab_probe
        for other in (lab_fd_limit, lab_file_limit, lab_probe):
            self.check(wire(other._receipt("unsupported_platform")), "invalid_receipt")

    def test_readiness_and_wait_bounds_are_mandatory_exact_in_all_states(self):
        for r in (claim(), claim(PARTIAL, "invalid_capture", None),
                  producer._receipt("nonroot_required")):
            fields = {
                "parent_ready_timeout_seconds": 1, "parent_ready_max_checks": 21,
                "parent_ready_poll_interval_ms": 50, "parent_wall_timeout_seconds": 1,
                "parent_reap_timeout_seconds": 2, "child_sleep_seconds": 3,
            }
            for name, exact in fields.items():
                bounds = r["configured_local_bounds"]
                with self.subTest(reason=r["reason"], field=name):
                    self.assertEqual(bounds[name], exact)
                    del bounds[name]
                    self.check(wire(r), "invalid_receipt")
                    for wrong in (exact + 1, str(exact), True, None):
                        bounds[name] = wrong
                        self.check(wire(r), "invalid_receipt")
                    bounds[name] = exact
            # An old receipt lacking the entire readiness gate is not v1 evidence.
            for name in ("parent_ready_timeout_seconds", "parent_ready_max_checks",
                         "parent_ready_poll_interval_ms"):
                del r["configured_local_bounds"][name]
            self.check(wire(r), "invalid_receipt")

    def test_effective_limits_exact_no_type_coercion(self):
        for key, cap in LIMITS.items():
            for bad in (cap - 1, cap + 1, False, str(cap), None):
                self.check(wire(claim(limits={**LIMITS, key: bad})), "invalid_receipt")
        for bad in (None, {}, [], {"open_files": 32}, {**LIMITS, "unknown": 1}):
            self.check(wire(claim(limits=bad)), "invalid_receipt")

    def test_fresh_checksum_does_not_validate_changed_contract(self):
        for key in claim():
            r = claim()
            del r[key]
            self.check(wire(r), "invalid_receipt")
        for key in FLAGS:
            for bad in (True, 0, None):
                self.check(wire({**claim(), key: bad}), "invalid_receipt")
        for key, bad in (("status", "not_ready"), ("scope", "private-marker"), ("control", "other"),
                         ("schema_version", 1), ("reason", []), ("extra", False), ("fixed_child", {})):
            self.check(wire({**claim(), key: bad}), "invalid_receipt")
        for key in ("fixed_child", "configured_local_bounds"):
            r = claim()
            r[key]["unknown"] = 1
            self.check(wire(r), "invalid_receipt")
            del r[key]["unknown"]
            r[key].pop(next(iter(r[key])))
            self.check(wire(r), "invalid_receipt")
        r = claim()
        r["configured_local_bounds"]["parent_wall_timeout_seconds"] = True  # not integer 1
        self.check(wire(r), "invalid_receipt")

    def test_wire_bounds_duplicates_numbers_and_checksum(self):
        data = wire(claim())
        self.check(data.ljust(reader.MAX_RECEIPT_BYTES), "valid_for_review_only")
        for bad in (data.ljust(reader.MAX_RECEIPT_BYTES + 1), data.decode(), bytearray(data), b"", b"\xff", data+b"{}",
                    b"[" * 1600 + b"]" * 1600, wire(None), wire([]), b'{"receipt":null}', b'[]',
                    data.replace(b'"receipt":', b'"receipt":[],"receipt":', 1),
                    data.replace(b'"cleanup":', b'"cleanup":null,"cleanup":', 1),
                    data.replace(b'"open_files":32', b'"open_files":32.0', 1),
                    data.replace(b'"open_files":32', b'"open_files":NaN', 1)):
            self.check(bad, "invalid_receipt")
        env = json.loads(data)
        for bad in (None, 1, "0"*64, env["receipt_sha256"].upper(), "1"*63, "private-marker"):
            self.check(canonical({**env, "receipt_sha256": bad}), "invalid_receipt")
        self.check(canonical({**env, "extra": 1}), "invalid_receipt")

    def test_reader_cli_status_exit_and_redaction(self):
        cmd = [sys.executable, "-B", "-m", "purposeguard.lab_timeout_receipt"]
        for args, data, status, exit_code in (
            ([], wire(claim()), "valid_for_review_only", 0),
            ([], wire(claim(PARTIAL, "invalid_capture", None)), "valid_not_ready", 1),
            ([], b"private-marker", "invalid_receipt", 2),
            (["private-marker"], wire(claim()), "invalid_receipt", 2),
            ([], wire(claim()).ljust(reader.MAX_RECEIPT_BYTES + 1), "invalid_receipt", 2),
        ):
            run = subprocess.run(cmd + args, input=data, capture_output=True, timeout=10)
            self.assertEqual(run.returncode, exit_code)
            self.assertEqual(run.stderr, b"")
            self.assertEqual(len(run.stdout.splitlines()), 1)
            self.assertNotIn(b"private-marker", run.stdout)
            self.assertEqual(json.loads(run.stdout)["status"], status)

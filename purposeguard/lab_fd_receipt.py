"""Offline reader for the fixed benign descriptor-limit v1 control; never runs it."""
import hashlib
import json
import re
import sys

from purposeguard.lab_fd_limit import _receipt
from purposeguard.lab_probe import _canonical, _nonfinite, _unique_pairs


MAX_RECEIPT_BYTES = 4096
SCOPE = ("Fixed descriptor control: checksum and reported state consistency only. "
         "Source, freshness, run binding and containment are unverified. "
         "No execution is authorized.")
_LIMITS = {"cpu_seconds": 2, "address_space_bytes": 134217728,
           "file_size_bytes": 4096, "open_files": 8}
_PRECHECKS = ("unsupported_platform", "unsupported_arguments", "nonroot_required")
_FAILURES = ("inherited_limit_lower", "control_not_observed", "timeout", "child_failed",
             "invalid_child_receipt", "local_trial_failed")
_CLEANUPS = ("scratch_path_absent", "scratch_path_remains", "unavailable")


def _consistent(receipt):
    if not isinstance(receipt, dict):
        return False
    reason = receipt.get("reason")
    if reason in _PRECHECKS:
        return _canonical(receipt) == _canonical(_receipt(reason))
    if reason not in ("expected_denial_observed", "local_checks_incomplete"):
        return False
    child = receipt.get("fixed_child")
    if not isinstance(child, dict) or child.keys() != {
        "outcome", "effective_rlimits", "parent_fixture_verified", "cleanup"
    }:
        return False
    outcome, cleanup = child["outcome"], child["cleanup"]
    verified, limits = child["parent_fixture_verified"], child["effective_rlimits"]
    if cleanup not in _CLEANUPS and not (outcome == "local_trial_failed" and cleanup == "not_started"):
        return False
    if outcome == "expected_emfile_and_recovery":
        # This is a report of both denial AND recovery, not merely an open-file limit readback.
        if type(verified) is not bool or _canonical(limits) != _canonical(_LIMITS):
            return False
    elif outcome not in _FAILURES or verified is not None or limits is not None:
        return False
    observed = (outcome == "expected_emfile_and_recovery" and verified is True
                and cleanup == "scratch_path_absent")
    expected = _receipt("expected_denial_observed" if observed else "local_checks_incomplete", child)
    # Check all fixed fields (including exact false, not integer zero); ignore JSON ordering.
    return _canonical(receipt) == _canonical(expected)


def _result(status="invalid_receipt", reason=None, digest=None):
    return dict(status=status, receipt_valid=status != "invalid_receipt", receipt_reason=reason,
                receipt_sha256=digest, source_authenticated=False, guest_isolation_verified=False,
                launch_authorized=False, scope=SCOPE)


def validate_receipt(data: bytes) -> dict:
    """Accept bounded public receipt bytes only; never return any unvalidated fields."""
    if type(data) is not bytes or not 1 <= len(data) <= MAX_RECEIPT_BYTES:
        return _result()
    try:
        envelope = json.loads(data.decode("ascii"), object_pairs_hook=_unique_pairs,
                              parse_float=_nonfinite, parse_constant=_nonfinite)
        if not isinstance(envelope, dict) or envelope.keys() != {"receipt", "receipt_sha256"}:
            return _result()
        receipt, digest = envelope["receipt"], envelope["receipt_sha256"]
        if (not isinstance(digest, str) or re.fullmatch(r"[0-9a-f]{64}", digest) is None
                or digest != hashlib.sha256(_canonical(receipt)).hexdigest() or not _consistent(receipt)):
            return _result()
    except (ValueError, RecursionError):
        return _result()
    status = ("valid_for_review_only" if receipt["reason"] == "expected_denial_observed"
              else "valid_not_ready")
    return _result(status, receipt["reason"], digest)


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    result = _result()
    if not args:
        try:
            result = validate_receipt(sys.stdin.buffer.read(MAX_RECEIPT_BYTES + 1))
        except (AttributeError, OSError, ValueError):
            pass
    print(_canonical(result).decode("ascii"))
    return {"valid_for_review_only": 0, "valid_not_ready": 1, "invalid_receipt": 2}[result["status"]]


if __name__ == "__main__":
    raise SystemExit(main())

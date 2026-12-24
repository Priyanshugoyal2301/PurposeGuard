"""Offline consistency check for the fixed sleeping-child timeout receipt; stdin only."""
import hashlib
import json
import re
import sys

from purposeguard.lab_probe import _canonical, _nonfinite, _unique_pairs
from purposeguard.lab_timeout import _receipt

MAX_RECEIPT_BYTES = 4096
SCOPE = ("Fixed timeout control: checksum and reported state consistency only. "
         "Source, freshness, run binding and containment are unverified. No execution is authorized.")
_PRECHECKS = ("unsupported_arguments", "unsupported_platform", "nonroot_required")
_SUCCESS = "ready_only_reaped_sigkill"
_OBSERVED = "expected_timeout_observed"
_PARTIAL = "local_checks_incomplete"
_FAILURES = ("completed_before_deadline", "termination_unconfirmed", "invalid_capture", "local_trial_failed")
_CLEANUPS = ("scratch_path_absent", "scratch_path_remains", "unavailable")
_LIMITS = {"cpu_seconds": 2, "address_space_bytes": 134217728, "file_size_bytes": 4096, "open_files": 32}


def _consistent(receipt):
    if not isinstance(receipt, dict):
        return False
    reason = receipt.get("reason")
    if reason in _PRECHECKS:
        return _canonical(receipt) == _canonical(_receipt(reason))
    if reason not in (_PARTIAL, _OBSERVED):
        return False
    child = receipt.get("fixed_child")
    if not isinstance(child, dict) or child.keys() != {"outcome", "cleanup", "effective_rlimits"}:
        return False
    outcome, cleanup = child["outcome"], child["cleanup"]
    if cleanup not in _CLEANUPS and not (cleanup == "not_started" and outcome == "local_trial_failed"):
        return False
    # The producer's success enum reports READY observed before the deadline
    # wait, then timeout, SIGKILL/reap of the exact child and READY-only final
    # capture (no completion). The offline reader did not observe those events.
    if outcome == _SUCCESS:
        if _canonical(child["effective_rlimits"]) != _canonical(_LIMITS):
            return False
    elif outcome not in _FAILURES or child["effective_rlimits"] is not None:
        return False
    observed = outcome == _SUCCESS and cleanup == "scratch_path_absent"
    expected = _receipt(_OBSERVED if observed else _PARTIAL, child)
    # Exact static fields and types, including false vs 0. Key order is irrelevant.
    return _canonical(receipt) == _canonical(expected)


def _result(status="invalid_receipt", reason=None, digest=None):
    return dict(status=status, receipt_valid=status != "invalid_receipt", receipt_reason=reason,
                receipt_sha256=digest, source_authenticated=False, guest_isolation_verified=False,
                launch_authorized=False, scope=SCOPE)


def validate_receipt(data: bytes) -> dict:
    """Read data only; the digest covers the canonical inner receipt, not its envelope."""
    if type(data) is not bytes or not 1 <= len(data) <= MAX_RECEIPT_BYTES:
        return _result()
    try:
        env = json.loads(data.decode("ascii"), object_pairs_hook=_unique_pairs,
                         parse_constant=_nonfinite, parse_float=_nonfinite)
        if not isinstance(env, dict) or env.keys() != {"receipt", "receipt_sha256"}:
            return _result()
        receipt, digest = env["receipt"], env["receipt_sha256"]
        if (not isinstance(digest, str) or re.fullmatch("[0-9a-f]{64}", digest) is None
                or digest != hashlib.sha256(_canonical(receipt)).hexdigest() or not _consistent(receipt)):
            return _result()
    except (ValueError, RecursionError):
        return _result()
    status = "valid_for_review_only" if receipt["reason"] == _OBSERVED else "valid_not_ready"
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

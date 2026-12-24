"""Review the fixed file-size control's v1 console envelope; never run the control."""
import hashlib
import json
import re
import sys

from purposeguard.lab_file_limit import _canonical, _noninteger, _parse_child, _receipt, _unique_pairs


MAX_RECEIPT_BYTES = 4096
CLEANUPS = ("scratch_path_absent", "scratch_path_remains", "unavailable")
SCOPE = (
    "Fixed file-size control: checksum and reported state consistency only. "
    "Source, freshness, run binding and containment are unverified. "
    "No execution is authorized."
)


def _consistent(receipt):
    if not isinstance(receipt, dict):
        return False
    reason = receipt.get("reason")
    if reason in ("unsupported_platform", "unsupported_arguments", "nonroot_required"):
        # The producer did not start a child. Canonical equality also distinguishes 0 from false.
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
    if cleanup not in CLEANUPS and not (outcome == "local_trial_failed" and cleanup == "not_started"):
        return False
    if outcome in ("child_failed", "timeout", "invalid_child_receipt", "local_trial_failed"):
        if limits is not None or verified is not None:
            return False
    else:
        # Reuse the producer's pure v1 child-field parser, not its execution code.
        _parse_child(_canonical({"outcome": outcome, "effective_rlimits": limits}))
        # A readback-bearing child result follows opening the fixture with
        # stdin, stdout and stderr occupied; an fd limit of 3 cannot fit it.
        if limits is not None and limits["open_files"] < 4:
            return False
        if outcome == "expected_efbig":
            if type(verified) is not bool:
                return False
        elif verified is not None:
            return False
    observed = outcome == "expected_efbig" and verified is True and cleanup == "scratch_path_absent"
    expected = _receipt("expected_denial_observed" if observed else "local_checks_incomplete", child)
    return _canonical(receipt) == _canonical(expected)


def _result(status="invalid_receipt", reason=None, digest=None):
    return dict(
        status=status, receipt_valid=status != "invalid_receipt", receipt_reason=reason,
        receipt_sha256=digest, source_authenticated=False, guest_isolation_verified=False,
        launch_authorized=False, scope=SCOPE,
    )


def validate_receipt(data: bytes) -> dict:
    """Validate bounded untrusted bytes, returning only allowlisted review metadata."""
    if not isinstance(data, bytes) or not 1 <= len(data) <= MAX_RECEIPT_BYTES:
        return _result()
    try:
        envelope = json.loads(data.decode("ascii"), object_pairs_hook=_unique_pairs,
                              parse_constant=_noninteger, parse_float=_noninteger)
        if not isinstance(envelope, dict) or envelope.keys() != {"receipt", "receipt_sha256"}:
            return _result()
        receipt, digest = envelope["receipt"], envelope["receipt_sha256"]
        if (not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)
                or digest != hashlib.sha256(_canonical(receipt)).hexdigest()
                or not _consistent(receipt)):
            return _result()
    except (ValueError, RecursionError):
        return _result()
    status = "valid_for_review_only" if receipt["reason"] == "expected_denial_observed" else "valid_not_ready"
    return _result(status, receipt["reason"], digest)


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    result = _result()
    if not args:
        try:
            buffer = getattr(sys.stdin, "buffer", None)
            if buffer is not None and not buffer.closed:
                result = validate_receipt(buffer.read(MAX_RECEIPT_BYTES + 1))
        except (OSError, ValueError):
            pass
    print(_canonical(result).decode("ascii"))
    return {"valid_for_review_only": 0, "valid_not_ready": 1, "invalid_receipt": 2}[result["status"]]


if __name__ == "__main__":
    raise SystemExit(main())

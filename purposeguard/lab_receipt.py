"""Check the fixed benign probe console receipt as bounded, untrusted data."""
import hashlib
import json
import re
import sys

from purposeguard.lab_probe import (
    FIXTURE, LIMITS, UNAVAILABLE, _canonical, _nonfinite, _receipt, _unique_pairs,
)


MAX_RECEIPT_BYTES = 4096
DIGEST = re.compile(r"[0-9a-f]{64}")
REVIEW_STATUS = "local_observations_complete_for_review"
EMPTY_RECEIPT = _receipt("unsupported_platform")  # Pure template, not a probe.
STATIC_FIELDS = {
    key: _canonical(value) for key, value in EMPTY_RECEIPT.items()
    if key not in {"status", "reason", "local_observations", "fixed_child"}
}
ROUTE_VALUES = {"no_rows_observed", "loopback_rows_only", "nonloopback_rows_observed", UNAVAILABLE}
OBSERVATION_VALUES = {
    "proc_interfaces": {"loopback_only", "nonloopback_observed", "loopback_not_observed", UNAVAILABLE},
    "proc_ipv4_routes": ROUTE_VALUES,
    "proc_ipv6_routes": ROUTE_VALUES,
    "proc_selected_share_filesystems": {"no_selected_share_observed", "selected_share_observed", UNAVAILABLE},
    "fixed_null_device_metadata": {"expected_character_device", "unexpected", UNAVAILABLE},
}
CLEANUPS = ("scratch_path_absent", "scratch_path_remains", UNAVAILABLE)
SCOPE = (
    "Checksum and fixed schema/state consistency only, unbound to a run. Source identity and freshness "
    "are unverified. The input cap is not a transport quota. No containment, guest verification, "
    "or launch authorization."
)


def _keys(value, expected):
    return isinstance(value, dict) and value.keys() == expected


def _child_consistent(child):
    if not _keys(child, EMPTY_RECEIPT["fixed_child"].keys()):
        return False
    state, cleanup = child["status"], child["cleanup"]
    limits, trip, size = child["effective_rlimits"], child["fixture_round_trip"], child["verified_fixture_bytes"]
    if limits is not None and (not _keys(limits, LIMITS.keys()) or any(
        type(value) is not int or not 0 < value <= LIMITS[key][1]
        for key, value in limits.items()
    )):
        return False
    if limits is not None:
        # The fixed child opens the fixture with fds 0-2 occupied, then prints
        # these JSON readbacks to a fresh regular file under the same bounds.
        # print() appends LF; the parent accepts the child output only on exit 0.
        child_bytes = len((json.dumps({"effective_rlimits": limits}, sort_keys=True) + "\n").encode("ascii"))
        if limits["open_files"] < 4 or limits["file_size_bytes"] < child_bytes:
            return False
    if state == "completed":
        return (cleanup in CLEANUPS and limits is not None and trip is True
                and type(size) is int and size == len(FIXTURE) and size <= limits["file_size_bytes"])
    if state == "timeout":
        return cleanup in CLEANUPS and limits is None and trip is None and size is None
    if state == "failed" and size is None:
        if limits is None:
            return trip is None and cleanup in (*CLEANUPS, "not_started")
        return trip is False and cleanup in CLEANUPS
    return False


def _scope_consistent(receipt):
    if not _keys(receipt, EMPTY_RECEIPT.keys()) or any(
        _canonical(receipt[key]) != expected for key, expected in STATIC_FIELDS.items()
    ):
        return False
    reason, status = receipt["reason"], receipt["status"]
    observations, child = receipt["local_observations"], receipt["fixed_child"]
    if reason in ("unsupported_platform", "unsupported_arguments"):
        return (status == "not_ready"
                and _canonical(observations) == _canonical(EMPTY_RECEIPT["local_observations"])
                and _canonical(child) == _canonical(EMPTY_RECEIPT["fixed_child"]))

    if not _keys(observations, OBSERVATION_VALUES.keys()) or not _child_consistent(child):
        return False
    if any(not isinstance(value, str) or value not in OBSERVATION_VALUES[key]
           for key, value in observations.items()):
        return False
    clear_routes = ("no_rows_observed", "loopback_rows_only")
    complete = (
        observations["proc_interfaces"] == "loopback_only"
        and observations["proc_ipv4_routes"] in clear_routes
        and observations["proc_ipv6_routes"] in clear_routes
        and observations["proc_selected_share_filesystems"] == "no_selected_share_observed"
        and observations["fixed_null_device_metadata"] == "expected_character_device"
        and child["status"] == "completed" and child["cleanup"] == "scratch_path_absent"
    )
    return (reason, status) == (
        ("complete_local_checks", REVIEW_STATUS) if complete else ("local_checks_incomplete", "not_ready")
    )


def _result(status="invalid_receipt", reason=None, digest=None):
    return dict(
        status=status, receipt_valid=status != "invalid_receipt", receipt_reason=reason,
        receipt_sha256=digest, source_authenticated=False, guest_isolation_verified=False,
        launch_authorized=False, scope=SCOPE,
    )


def validate_receipt(data):
    """Return a redacted result. A valid receipt never proves where it came from."""
    if not isinstance(data, bytes) or not 1 <= len(data) <= MAX_RECEIPT_BYTES:
        return _result()
    try:
        # This v1 console format has integer quantities only.
        envelope = json.loads(data.decode("ascii"), object_pairs_hook=_unique_pairs,
                              parse_constant=_nonfinite, parse_float=_nonfinite)
        if not _keys(envelope, {"receipt", "receipt_sha256"}):
            return _result()
        receipt, digest = envelope["receipt"], envelope["receipt_sha256"]
        if (not isinstance(digest, str) or DIGEST.fullmatch(digest) is None
                or digest != hashlib.sha256(_canonical(receipt)).hexdigest()
                or not _scope_consistent(receipt)):
            return _result()
    except (ValueError, RecursionError):
        return _result()
    status = "valid_for_review_only" if receipt["status"] == REVIEW_STATUS else "valid_not_ready"
    return _result(status, receipt["reason"], digest)


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    result = _result()
    if not args:
        try:
            buffer = getattr(sys.stdin, "buffer", None)
            read = getattr(buffer, "read", None)
            if callable(read) and getattr(buffer, "closed", True) is False:
                result = validate_receipt(read(MAX_RECEIPT_BYTES + 1))
        except (OSError, ValueError):
            pass
    print(_canonical(result).decode("ascii"))
    return {"valid_for_review_only": 0, "valid_not_ready": 1, "invalid_receipt": 2}[result["status"]]


if __name__ == "__main__":
    raise SystemExit(main())

"""Compare a fixed-trial receipt with a *separately supplied* review record.

CLI: two ASCII JSON lines on stdin: review record, then receipt envelope.
The expected digest is of the canonical inner receipt, not the envelope bytes.
Matching does not establish who supplied either record, when, or from which run.
"""
import json
import sys

from purposeguard import lab_fd_receipt, lab_file_receipt, lab_receipt, lab_timeout_receipt
from purposeguard.lab_probe import _canonical, _nonfinite, _unique_pairs

VALIDATORS = {"round_trip": lab_receipt, "file_size_limit": lab_file_receipt,
              "file_descriptor_limit": lab_fd_receipt, "wall_timeout": lab_timeout_receipt}

MAX_RECORD_BYTES = 512
MAX_RECEIPT_BYTES = 4096
# Each line may have CRLF; allow an unterminated final line too.
MAX_INPUT_BYTES = MAX_RECORD_BYTES + MAX_RECEIPT_BYTES + 4
SCOPE = ("Consistency with a caller-provided record only. Identical receipts from "
         "different runs can match. No source authentication, freshness, run binding, "
         "guest isolation verification, or launch authorization.")
EXIT = {"matches_record_for_review_only": 0, "matches_record_not_ready": 1,
        "checksum_mismatch": 1, "invalid_receipt": 2, "invalid_record": 2,
        "invalid_input": 2}


def _result(status):
    return dict(status=status, source_authenticated=False, freshness_verified=False,
                run_bound=False, guest_isolation_verified=False, launch_authorized=False,
                scope=SCOPE)


def compare_receipt(receipt_bytes, record_bytes):
    """Accept bytes only. Do not open files, run a probe, or echo inputs."""
    if type(record_bytes) is not bytes or not 0 < len(record_bytes) <= MAX_RECORD_BYTES:
        return _result("invalid_record")
    try:
        record = json.loads(record_bytes.decode("ascii"), object_pairs_hook=_unique_pairs,
                            parse_float=_nonfinite, parse_constant=_nonfinite)
    except (ValueError, RecursionError):
        return _result("invalid_record")
    if (not isinstance(record, dict)
            or record.keys() != {"schema_version", "trial", "expected_receipt_sha256"}
            or record["schema_version"] != "1.0"
            or not isinstance(record["trial"], str) or record["trial"] not in VALIDATORS
            or not isinstance(record["expected_receipt_sha256"], str)
            or lab_receipt.DIGEST.fullmatch(record["expected_receipt_sha256"]) is None):
        return _result("invalid_record")
    if type(receipt_bytes) is not bytes or not 0 < len(receipt_bytes) <= MAX_RECEIPT_BYTES:
        return _result("invalid_receipt")

    checked = VALIDATORS[record["trial"]].validate_receipt(receipt_bytes)
    if checked["status"] not in ("valid_for_review_only", "valid_not_ready"):
        return _result("invalid_receipt")
    if checked["receipt_sha256"] != record["expected_receipt_sha256"]:
        return _result("checksum_mismatch")
    return _result("matches_record_not_ready" if checked["status"] == "valid_not_ready"
                   else "matches_record_for_review_only")


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    result = _result("invalid_input")
    if not args:
        try:
            data = sys.stdin.buffer.read(MAX_INPUT_BYTES + 1)
            if type(data) is bytes and len(data) <= MAX_INPUT_BYTES:
                lines = data.removesuffix(b"\n").split(b"\n")
                if len(lines) == 2:
                    result = compare_receipt(lines[1].removesuffix(b"\r"),
                                             lines[0].removesuffix(b"\r"))
        except (AttributeError, OSError, ValueError):
            pass
    print(_canonical(result).decode("ascii"))
    return EXIT[result["status"]]


if __name__ == "__main__":
    raise SystemExit(main())

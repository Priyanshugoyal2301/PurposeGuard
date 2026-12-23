"""One fixed, benign Linux regular-file size negative control; never authorization."""
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile


LIMITS = {
    "cpu_seconds": ("RLIMIT_CPU", 2),
    "address_space_bytes": ("RLIMIT_AS", 128 * 1024 * 1024),
    "file_size_bytes": ("RLIMIT_FSIZE", 4096),
    "open_files": ("RLIMIT_NOFILE", 32),
}
FILE_BYTES = LIMITS["file_size_bytes"][1]
FIXTURE = b"P" * FILE_BYTES
SCRATCH_ROOT = Path("/tmp")
WALL_TIMEOUT_SECONDS = 5
OUTPUT_PARSE_LIMIT = 1024

# Fixed reviewed code and bytes only; no caller-selected command, file or data.
CHILD = f"LIMITS = {LIMITS!r}\nFILE_BYTES = {FILE_BYTES}\n" + r"""
import errno
import json
import os
import resource
import signal

def trial():
    if os.geteuid() == 0:
        raise ValueError("non-root only")
    effective = {}
    for key, (name, requested) in LIMITS.items():
        old = resource.getrlimit(getattr(resource, name))
        value = min([requested] + [n for n in old if n != resource.RLIM_INFINITY])
        if value <= 0:
            raise ValueError("positive bounds required")
        effective[key] = value
    if effective["file_size_bytes"] != FILE_BYTES:
        return {"outcome": "inherited_file_limit_lower", "effective_rlimits": None}
    for key, (name, _) in LIMITS.items():
        kind = getattr(resource, name)
        value = effective[key]
        resource.setrlimit(kind, (value, value))
        if resource.getrlimit(kind) != (value, value):
            raise ValueError("bounds not confirmed")

    # Explicit signal handling so the single expected write denial is observable
    # as errno EFBIG rather than termination of this fixed child.
    signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
    fd = os.open("fixture.bin", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        if os.write(fd, b"P" * FILE_BYTES) != FILE_BYTES or os.fstat(fd).st_size != FILE_BYTES:
            outcome = "initial_write_incomplete"
        else:
            try:
                os.write(fd, b"X")
            except OSError as exc:
                outcome = "expected_efbig" if exc.errno == errno.EFBIG else "different_write_error"
            else:
                outcome = "append_not_denied"
            if os.fstat(fd).st_size != FILE_BYTES:
                outcome = "file_size_changed"
    finally:
        os.close(fd)
    return {"outcome": outcome, "effective_rlimits": effective}

print(json.dumps(trial(), sort_keys=True, separators=(",", ":")))
"""

_CHILD_OUTCOMES = {
    "expected_efbig", "initial_write_incomplete", "different_write_error",
    "append_not_denied", "file_size_changed", "inherited_file_limit_lower",
}
_SCOPE = (
    "One fixed benign non-root Linux process regular-file size control. Only the "
    "specific 4096-byte boundary and one-byte append denial are in scope; other "
    "process limit enforcement, timeouts, output transport, VM-wide quotas and "
    "containment are not established. Scratch mount and guest controller require "
    "separate observations. Receipt checksum is not source authentication, "
    "freshness, or run binding. No execution authorization."
)


def _unique_pairs(items):
    result = {}
    for key, item in items:
        if key in result:
            raise ValueError("duplicate field")
        result[key] = item
    return result


def _noninteger(_):
    raise ValueError("noninteger number")


def _parse_child(data):
    """Accept only closed, bounded, consistent child result fields."""
    if not isinstance(data, bytes) or not 1 <= len(data) <= OUTPUT_PARSE_LIMIT:
        raise ValueError("invalid child size")
    result = json.loads(data.decode("ascii"), object_pairs_hook=_unique_pairs,
                        parse_float=_noninteger, parse_constant=_noninteger)
    if not isinstance(result, dict) or result.keys() != {"outcome", "effective_rlimits"}:
        raise ValueError("unexpected child fields")
    outcome, effective = result["outcome"], result["effective_rlimits"]
    if not isinstance(outcome, str) or outcome not in _CHILD_OUTCOMES:
        raise ValueError("unknown child outcome")
    if outcome == "inherited_file_limit_lower":
        if effective is not None:
            raise ValueError("unobserved bounds")
    elif (not isinstance(effective, dict) or effective.keys() != LIMITS.keys()
          or any(type(value) is not int or not 0 < value <= LIMITS[key][1]
                 for key, value in effective.items())
          or effective["file_size_bytes"] != FILE_BYTES):
        raise ValueError("unexpected effective bounds")
    return result


def _result(outcome, effective=None, parent_verified=None):
    return dict(outcome=outcome, effective_rlimits=effective,
                parent_fixture_verified=parent_verified)


def _verify_fixture(scratch):
    """Read at most one extra byte from the fixed regular file, not a device/link."""
    path = scratch / "fixture.bin"
    if not stat.S_ISREG(path.lstat().st_mode):
        return False
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as item:
        metadata = os.fstat(item.fileno())
        return (stat.S_ISREG(metadata.st_mode) and metadata.st_nlink == 1
                and metadata.st_size == FILE_BYTES
                and item.read(FILE_BYTES + 1) == FIXTURE)


def _run_fixed(scratch):
    with (scratch / "receipt.json").open("x+b") as capture:
        run = subprocess.run(
            [sys.executable, "-I", "-S", "-B", "-c", CHILD],
            cwd=scratch, env={}, stdin=subprocess.DEVNULL, stdout=capture,
            stderr=subprocess.DEVNULL, timeout=WALL_TIMEOUT_SECONDS, check=False,
        )
        capture.seek(0)
        raw = capture.read(OUTPUT_PARSE_LIMIT + 1)
    if run.returncode != 0:
        return _result("child_failed")
    try:
        child = _parse_child(raw)
    except (ValueError, RecursionError):
        return _result("invalid_child_receipt")
    outcome, effective = child["outcome"], child["effective_rlimits"]
    if outcome != "expected_efbig":
        return _result(outcome, effective)
    try:
        verified = _verify_fixture(scratch)
    except OSError:
        verified = False
    return _result(outcome, effective, verified)


def _cleanup_status(path):
    if path is None:
        return "not_started"
    try:
        path.lstat()
    except FileNotFoundError:
        return "scratch_path_absent"
    except OSError:
        return "unavailable"
    return "scratch_path_remains"


def _child_trial():
    path = None
    try:
        root = SCRATCH_ROOT.lstat()
        if not stat.S_ISDIR(root.st_mode):
            raise OSError("unexpected scratch root")
        if os.name == "posix" and (
            root.st_uid not in (0, os.geteuid()) or
            (root.st_mode & (stat.S_IWGRP | stat.S_IWOTH) and not root.st_mode & stat.S_ISVTX)
        ):
            raise OSError("unexpected scratch root ownership or permissions")
        with tempfile.TemporaryDirectory(prefix="purposeguard-file-limit-", dir=SCRATCH_ROOT) as folder:
            path = Path(folder)
            metadata = path.lstat()
            if not stat.S_ISDIR(metadata.st_mode) or (
                os.name == "posix" and (metadata.st_uid != os.geteuid() or metadata.st_mode & 0o077)
            ):
                raise OSError("unexpected private scratch permissions")
            result = _run_fixed(path)
    except subprocess.TimeoutExpired:
        result = _result("timeout")
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError):
        result = _result("local_trial_failed")
    return dict(result, cleanup=_cleanup_status(path))


def _receipt(reason, child=None):
    if child is None:
        child = dict(_result("not_started"), cleanup="not_started")
    return {
        "schema_version": "1.0",
        "control": "fixed_regular_file_size",
        "status": "negative_control_observed_for_review" if reason == "expected_denial_observed" else "not_ready",
        "reason": reason,
        "launch_authorized": False,
        "guest_isolation_verified": False,
        "source_authenticated": False,
        "fixed_child": child,
        "configured_local_bounds": {
            "initial_file_bytes": FILE_BYTES,
            "attempted_append_bytes": 1,
            "parent_wall_timeout_seconds": WALL_TIMEOUT_SECONDS,
            "parent_receipt_parse_bytes": OUTPUT_PARSE_LIMIT,
            "requested_child_rlimits": {key: cap for key, (_, cap) in LIMITS.items()},
        },
        "scope": _SCOPE,
    }


def probe():
    """Observe this one fixed operation only; unsupported contexts do no work."""
    if sys.platform != "linux":
        return _receipt("unsupported_platform")
    if os.geteuid() == 0:
        return _receipt("nonroot_required")
    child = _child_trial()
    observed = (child["outcome"] == "expected_efbig"
                and child["parent_fixture_verified"] is True
                and child["cleanup"] == "scratch_path_absent")
    return _receipt("expected_denial_observed" if observed else "local_checks_incomplete", child)


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    receipt = _receipt("unsupported_arguments") if args else probe()
    digest = hashlib.sha256(_canonical(receipt)).hexdigest()
    print(_canonical(dict(receipt=receipt, receipt_sha256=digest)).decode("ascii"))
    return 0 if receipt["status"] == "negative_control_observed_for_review" else 2


if __name__ == "__main__":
    raise SystemExit(main())

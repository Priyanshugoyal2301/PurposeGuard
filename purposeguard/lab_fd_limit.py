"""One offline, fixed non-root Linux descriptor-limit negative control; no authorization."""
import hashlib
from itertools import islice
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile


FIXTURE = b"PG-FD-v1\n"
LIMITS = {
    "cpu_seconds": ("RLIMIT_CPU", 2),
    "address_space_bytes": ("RLIMIT_AS", 134217728),
    "file_size_bytes": ("RLIMIT_FSIZE", 4096),
    "open_files": ("RLIMIT_NOFILE", 8),
}
SCRATCH_ROOT = Path("/tmp")
WALL_TIMEOUT_SECONDS = 5
OUTPUT_PARSE_LIMIT = 1024
SUCCESS = "expected_emfile_and_recovery"

# Only these definitions and a fixed entry point are passed to an isolated
# interpreter. Keeping the entry point separate permits mocked unit tests with
# no real child, no resource-limit changes and no opens.
_CHILD_DEFS = f"LIMITS = {LIMITS!r}\nFIXTURE = {FIXTURE!r}\nSUCCESS = {SUCCESS!r}\n" + r"""
import errno
import json
import os
import resource

def confirm_bounds():
    for _, (name, cap) in LIMITS.items():
        old = resource.getrlimit(getattr(resource, name))
        if any(n != resource.RLIM_INFINITY and n < cap for n in old):
            return False  # even a lower soft bound is never raised
    for _, (name, cap) in LIMITS.items():
        kind = getattr(resource, name)
        resource.setrlimit(kind, (cap, cap))
        if resource.getrlimit(kind) != (cap, cap):
            raise ValueError("readback")
    return True

def fixed_sequence():
    # Only 0,1,2 are reserved. A different starting state is inconclusive.
    for n in range(3):
        os.fstat(n)
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    held = []
    try:
        for n in range(3, 8):
            fd = os.open("fixture.bin", flags)
            held.append(fd)
            if fd != n:
                return False
        try:
            extra = os.open("fixture.bin", flags)
        except OSError as exc:
            if exc.errno != errno.EMFILE:
                return False
        else:
            held.append(extra)
            return False
        os.close(held.pop())
        reopened = os.open("fixture.bin", flags)
        held.append(reopened)
        if (reopened != 7 or os.read(reopened, len(FIXTURE) + 1) != FIXTURE
                or os.read(reopened, 1) != b""):
            return False
    finally:
        for fd in reversed(held):
            os.close(fd)
    for n in range(3, 8):
        try:
            os.fstat(n)
        except OSError as exc:
            if exc.errno == errno.EBADF:
                continue
        return False
    return True

def trial():
    outcome, effective = "control_not_observed", None
    try:
        if os.geteuid() != 0:
            if not confirm_bounds():
                outcome = "inherited_limit_lower"
            elif fixed_sequence():
                effective = {key: cap for key, (_, cap) in LIMITS.items()}
                outcome = SUCCESS
    except (AttributeError, OSError, ValueError, OverflowError):
        pass
    return {"outcome": outcome, "effective_rlimits": effective}
"""
CHILD = _CHILD_DEFS + '\nprint(json.dumps(trial(), sort_keys=True, separators=(",", ":")))\n'

_SCOPE = (
    "One fixed non-root Linux child's five successful read-only fixture opens, "
    "one EMFILE denial and one successful reopen/read after release at RLIMIT_NOFILE=8. "
    "This does not establish broader resource enforcement, authenticated transport, "
    "freshness, isolation, containment or execution authorization."
)


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate field")
        result[key] = value
    return result


def _not_integer(_):
    raise ValueError("noninteger")


def _parse_child(data):
    if type(data) is not bytes or not 1 <= len(data) <= OUTPUT_PARSE_LIMIT:
        raise ValueError("invalid child size")
    value = json.loads(data.decode("ascii"), object_pairs_hook=_unique_pairs,
                       parse_float=_not_integer, parse_constant=_not_integer)
    if type(value) is not dict or value.keys() != {"outcome", "effective_rlimits"}:
        raise ValueError("unexpected fields")
    outcome, effective = value["outcome"], value["effective_rlimits"]
    if outcome == SUCCESS:
        if not (type(effective) is dict and effective.keys() == LIMITS.keys()
                and all(type(effective[k]) is int and effective[k] == cap
                        for k, (_, cap) in LIMITS.items())):
            raise ValueError("unconfirmed bounds")
    elif outcome not in ("inherited_limit_lower", "control_not_observed") or effective is not None:
        raise ValueError("unexpected child result")
    return value


def _result(outcome, effective=None, parent_verified=None):
    return dict(outcome=outcome, effective_rlimits=effective, parent_fixture_verified=parent_verified)


def _identity(meta):
    return (meta.st_dev, meta.st_ino, meta.st_uid, meta.st_mode, meta.st_nlink,
            meta.st_size, meta.st_mtime_ns, meta.st_ctime_ns)


def _verify_fixture(path, expected):
    meta = path.lstat()
    if (not stat.S_ISREG(meta.st_mode) or stat.S_IMODE(meta.st_mode) != 0o400
            or meta.st_nlink != 1 or meta.st_size != len(FIXTURE)
            or meta.st_uid != os.geteuid() or _identity(meta) != expected):
        return False
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        return (_identity(os.fstat(fd)) == expected and os.read(fd, len(FIXTURE) + 1) == FIXTURE
                and os.read(fd, 1) == b"" and _identity(os.fstat(fd)) == expected
                and _identity(path.lstat()) == expected)
    finally:
        os.close(fd)


def _only_expected_entries(scratch):
    with os.scandir(scratch) as entries:
        return {entry.name for entry in islice(entries, 3)} == {"fixture.bin", "receipt.json"}


def _run_fixed(scratch):
    fixture = scratch / "fixture.bin"
    fd = os.open(fixture, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o400)
    try:
        if os.write(fd, FIXTURE) != len(FIXTURE):
            raise OSError("incomplete fixture")
        expected = _identity(os.fstat(fd))
    finally:
        os.close(fd)
    if not _verify_fixture(fixture, expected):
        raise OSError("unexpected initial fixture")
    capture_path = scratch / "receipt.json"
    with capture_path.open("x+b") as capture:
        run = subprocess.run(
            [sys.executable, "-I", "-S", "-B", "-c", CHILD], cwd=scratch, env={},
            close_fds=True, stdin=subprocess.DEVNULL, stdout=capture, stderr=subprocess.DEVNULL,
            timeout=WALL_TIMEOUT_SECONDS, check=False,
        )
        if run.returncode != 0:
            return _result("child_failed")
        capture.seek(0)
        try:
            child = _parse_child(capture.read(OUTPUT_PARSE_LIMIT + 1))
        except (ValueError, RecursionError):
            return _result("invalid_child_receipt")
        meta = os.fstat(capture.fileno())
        capture_intact = (stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1
                          and _identity(meta) == _identity(capture_path.lstat()))
    if child["outcome"] != SUCCESS:
        return _result(child["outcome"])
    try:
        verified = capture_intact and _only_expected_entries(scratch) and _verify_fixture(fixture, expected)
    except OSError:
        verified = False
    return _result(SUCCESS, child["effective_rlimits"], verified)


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
        if (not stat.S_ISDIR(root.st_mode) or root.st_uid not in (0, os.geteuid())
                or (root.st_mode & 0o022 and not root.st_mode & stat.S_ISVTX)):
            raise OSError("unexpected scratch root")
        with tempfile.TemporaryDirectory(prefix="purposeguard-fd-limit-", dir=SCRATCH_ROOT) as tmp:
            path = Path(tmp)
            st = path.lstat()
            if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
                raise OSError("unexpected scratch")
            result = _run_fixed(path)
    except subprocess.TimeoutExpired:
        result = _result("timeout")
    except (OSError, ValueError, subprocess.SubprocessError, RecursionError, AttributeError):
        result = _result("local_trial_failed")
    return dict(result, cleanup=_cleanup_status(path))


def _receipt(reason, child=None):
    if child is None:
        child = dict(_result("not_started"), cleanup="not_started")
    return {
        "schema_version": "1.0", "control": "fixed_readonly_fd_limit",
        "status": "negative_control_observed_for_review" if reason == "expected_denial_observed" else "not_ready",
        "reason": reason,
        "launch_authorized": False, "guest_isolation_verified": False, "source_authenticated": False,
        "fixed_child": child, "configured_local_bounds": {
            "fixture_bytes": len(FIXTURE), "expected_fixture_opens": 5,
            "parent_wall_timeout_seconds": WALL_TIMEOUT_SECONDS, "parent_receipt_parse_bytes": OUTPUT_PARSE_LIMIT,
            "requested_child_rlimits": {key: cap for key, (_, cap) in LIMITS.items()},
        }, "scope": _SCOPE,
    }


def probe():
    if sys.platform != "linux":
        return _receipt("unsupported_platform")
    if os.geteuid() == 0:
        return _receipt("nonroot_required")
    child = _child_trial()
    observed = (child["outcome"] == SUCCESS and child["parent_fixture_verified"] is True
                and child["cleanup"] == "scratch_path_absent")
    return _receipt("expected_denial_observed" if observed else "local_checks_incomplete", child)


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    receipt = _receipt("unsupported_arguments") if args else probe()
    envelope = dict(receipt=receipt, receipt_sha256=hashlib.sha256(_canonical(receipt)).hexdigest())
    print(_canonical(envelope).decode("ascii"))
    return 0 if receipt["status"] == "negative_control_observed_for_review" else 2


if __name__ == "__main__":
    raise SystemExit(main())

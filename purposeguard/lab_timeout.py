"""One fixed non-root Linux timeout control. No caller program, path, or input."""
import hashlib
from itertools import islice
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import tempfile
import time


READY = b"READY\n"
COMPLETE = b"COMPLETE\n"
SLEEP_SECONDS = 3
READY_TIMEOUT_SECONDS = 1
READY_MAX_CHECKS = 21
READY_POLL_INTERVAL_MS = 50
DEADLINE_SECONDS = 1
REAP_SECONDS = 2
OUTPUT_PARSE_LIMIT = 1024
SCRATCH_ROOT = Path("/tmp")
LIMITS = {
    "cpu_seconds": ("RLIMIT_CPU", 2),
    "address_space_bytes": ("RLIMIT_AS", 134217728),
    "file_size_bytes": ("RLIMIT_FSIZE", 4096),
    "open_files": ("RLIMIT_NOFILE", 32),
}
SUCCESS = "ready_only_reaped_sigkill"
_SCOPE = (
    "A positive observation covers only one fixed sleeping child on ordinary Linux: "
    "ready marker observed with the child still running before a separate parent wait, "
    "wait timeout, kill requested for that child, reaped status -SIGKILL, "
    "and only its ready marker captured. "
    "This is not CPU enforcement, a precision timing measurement, process-tree "
    "containment, authenticated transport, freshness, or execution authorization."
)

_CHILD_DEFS = (f"LIMITS = {LIMITS!r}\nREADY = {READY!r}\nCOMPLETE = {COMPLETE!r}\n"
               f"SLEEP_SECONDS = {SLEEP_SECONDS!r}\n") + """
import os
import resource
import stat
import time

def fixed_child():
    if os.geteuid() == 0 or not stat.S_ISREG(os.fstat(1).st_mode):
        return 2
    for name, cap in LIMITS.values():
        inherited = resource.getrlimit(getattr(resource, name))
        if any(n != resource.RLIM_INFINITY and n < cap for n in inherited):
            return 2  # do not raise a lower inherited soft or hard bound
    for name, cap in LIMITS.values():
        kind = getattr(resource, name)
        resource.setrlimit(kind, (cap, cap))
        if resource.getrlimit(kind) != (cap, cap):
            return 2
    # Direct writes, not buffered print: READY is emitted only after all readbacks.
    if os.write(1, READY) != len(READY):
        return 2
    time.sleep(SLEEP_SECONDS)
    return 0 if os.write(1, COMPLETE) == len(COMPLETE) else 2
"""
CHILD = _CHILD_DEFS + "\nraise SystemExit(fixed_child())\n"


def _result(outcome):
    # Nothing partial is promoted to a readback: the positive aggregate is
    # supported by the marker from this fixed child, not a generic promise.
    return dict(outcome=outcome, effective_rlimits=(
        {key: cap for key, (_, cap) in LIMITS.items()} if outcome == SUCCESS else None))


def _kill_reap(child):
    """Signal only this child; never rely on Popen.__exit__'s unbounded wait."""
    sent = False
    try:
        if child.poll() is not None:
            return False
        child.kill()
        sent = True
    except (OSError, subprocess.SubprocessError):
        pass
    try:
        status = child.wait(timeout=REAP_SECONDS)
    except (OSError, subprocess.SubprocessError):
        return False
    return sent and status == -signal.SIGKILL and child.returncode == status


def _hit_deadline(child, capture, path):
    # If the first wait itself errors, still try the bounded kill/reap, but
    # never treat that cleanup as evidence that the expected timeout occurred.
    timed_out = False
    needs_cleanup = True
    try:
        if not _await_ready(child, capture, path):
            return "invalid_capture"
        try:
            child.wait(timeout=DEADLINE_SECONDS)
        except subprocess.TimeoutExpired:
            timed_out = True
        else:
            needs_cleanup = False
            return "completed_before_deadline"
    finally:
        if needs_cleanup:
            reaped = _kill_reap(child)
    return SUCCESS if timed_out and reaped else "termination_unconfirmed"


def _capture_bytes(capture, path):
    st = os.fstat(capture.fileno())
    if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != os.geteuid()
            or stat.S_IMODE(st.st_mode) != 0o600 or st.st_size > OUTPUT_PARSE_LIMIT
            or not os.path.samestat(st, path.lstat())):
        return None
    # Popen shares stdout's open-file description with this parent. Seeking or
    # reading normally during readiness polling could move the child's offset.
    return os.pread(capture.fileno(), OUTPUT_PARSE_LIMIT + 1, 0)


def _await_ready(child, capture, path):
    deadline = time.monotonic() + READY_TIMEOUT_SECONDS
    for index in range(READY_MAX_CHECKS):
        if time.monotonic() >= deadline:
            break
        data = _capture_bytes(capture, path)
        if child.poll() is not None:
            break
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        if data == READY:
            return True
        if data != b"" or index + 1 == READY_MAX_CHECKS:
            break
        time.sleep(min(READY_POLL_INTERVAL_MS / 1000, remaining))
    return False


def _verify_capture(capture, path):
    if _capture_bytes(capture, path) != READY:
        return False
    with os.scandir(path.parent) as entries:
        return [e.name for e in islice(entries, 2)] == [path.name]


def _run_fixed(scratch):
    path = scratch / "markers.bin"
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "r+b", buffering=0) as capture:
        child = subprocess.Popen(
            [sys.executable, "-I", "-S", "-B", "-c", CHILD], cwd=scratch,
            env={}, close_fds=True, stdin=subprocess.DEVNULL, stdout=capture,
            stderr=subprocess.DEVNULL,
        )
        outcome = _hit_deadline(child, capture, path)
        if outcome == SUCCESS and not _verify_capture(capture, path):
            outcome = "invalid_capture"
    return _result(outcome)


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
    scratch = None
    try:
        root = SCRATCH_ROOT.lstat()
        if (not stat.S_ISDIR(root.st_mode) or root.st_uid not in (0, os.geteuid())
                or (root.st_mode & 0o022 and not root.st_mode & stat.S_ISVTX)):
            raise OSError("unexpected scratch root")
        with tempfile.TemporaryDirectory(prefix="purposeguard-timeout-", dir=SCRATCH_ROOT) as tmp:
            scratch = Path(tmp)
            st = scratch.lstat()
            if (not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid()
                    or stat.S_IMODE(st.st_mode) != 0o700):
                raise OSError("unexpected scratch")
            result = _run_fixed(scratch)
    except (AttributeError, OSError, ValueError, subprocess.SubprocessError):
        result = _result("local_trial_failed")
    return dict(result, cleanup=_cleanup_status(scratch))


def _receipt(reason, child=None):
    if child is None:
        child = dict(_result("not_started"), cleanup="not_started")
    return {
        "schema_version": "1.0", "control": "fixed_sleeping_child_timeout",
        "status": "negative_control_observed_for_review" if reason == "expected_timeout_observed" else "not_ready",
        "reason": reason, "fixed_child": child,
        "launch_authorized": False, "guest_isolation_verified": False, "source_authenticated": False,
        "configured_local_bounds": {
            "child_sleep_seconds": SLEEP_SECONDS, "parent_wall_timeout_seconds": DEADLINE_SECONDS,
            "parent_ready_timeout_seconds": READY_TIMEOUT_SECONDS, "parent_ready_max_checks": READY_MAX_CHECKS,
            "parent_ready_poll_interval_ms": READY_POLL_INTERVAL_MS,
            "parent_reap_timeout_seconds": REAP_SECONDS, "parent_capture_parse_bytes": OUTPUT_PARSE_LIMIT,
            "requested_child_rlimits": {key: cap for key, (_, cap) in LIMITS.items()},
        }, "scope": _SCOPE,
    }


def probe():
    if sys.platform != "linux" or sys.implementation.name != "cpython":
        return _receipt("unsupported_platform")
    if os.geteuid() == 0:
        return _receipt("nonroot_required")
    child = _child_trial()
    observed = child["outcome"] == SUCCESS and child["cleanup"] == "scratch_path_absent"
    return _receipt("expected_timeout_observed" if observed else "local_checks_incomplete", child)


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

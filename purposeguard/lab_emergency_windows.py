"""Fixed Windows sibling-process rehearsal; never observes or controls any VM.

The recorder and its two trusted children use anonymous per-run state. Only
a synchronize-only duplicate of the primary process handle reaches the guardian.
The recorder stays alive. A fixture read is not a hypervisor observation.
Legacy receipt keys named 'reaped' mean Python join/exit observation on a
retained Windows process handle, not POSIX waitpid. Use an ordinary session.
"""
import json
import multiprocessing as mp
import secrets
import sys
import threading
import time

from .lab_emergency_surrogate import (
    CHILD_S, HOST_ERRORS, START_NS, TRIAL_NS, _Failure, _validate,
)
from .lab_supervisor_surrogate import _dispose

if sys.platform == "win32":
    import _winapi as _api
else:
    _api = None

TOKEN_BYTES = 16
ZERO = bytes(TOKEN_BYTES)
# On CPython 3.11 for Windows monotonic_ns may use coarse GetTickCount64.
# perf_counter_ns is monotonic QPC, process-common on the supported versions.
_now = time.perf_counter_ns


def _remaining(end):
    left = end - _now()
    if left <= 0:
        raise _Failure("deadline")
    return left / 1_000_000_000


def _acquire(sem, end):
    if not sem.acquire(timeout=_remaining(end)):
        raise _Failure("deadline")
    _remaining(end)


def _supported():
    return (_api is not None and sys.platform == "win32"
            and sys.implementation.name == "cpython" and sys.version_info >= (3, 11)
            and threading.active_count() == 1)


class _Channel:
    def __init__(self, ctx):
        for name in ("delivery", "armed", "noticed", "challenge", "reply", "finish"):
            setattr(self, name, ctx.Semaphore(0))
        self.handle = ctx.RawValue("Q", 0)
        self.issued = ctx.RawArray("B", TOKEN_BYTES)
        self.echo = ctx.RawArray("B", TOKEN_BYTES)
        self.stamp = ctx.RawValue("q", 0)
        self.trace = ctx.RawArray("q", 6)


def _fixed_off():
    return b"fixed-off-fixture"


def _primary(ready, exit_request):
    try:
        ready.release()
        if not exit_request.acquire(timeout=CHILD_S):
            raise _Failure("deadline")
    except (_Failure, *HOST_ERRORS):
        raise SystemExit(3) from None


def _guardian_body(ch):
    if not ch.delivery.acquire(timeout=CHILD_S):
        raise _Failure("no_handle")
    handle = ch.handle.value
    if not handle:
        raise _Failure("no_handle")
    try:
        arm = _now()
        end = arm + TRIAL_NS
        if (_api.WaitForSingleObject(handle, 0) != _api.WAIT_TIMEOUT
                or _fixed_off() != b"fixed-off-fixture"):
            raise _Failure("preflight")
        ch.trace[0:2] = (arm, _now())
        _remaining(end)
        ch.armed.release()
        timeout_ms = max(1, int(_remaining(end) * 1000))
        if _api.WaitForSingleObject(handle, timeout_ms) != _api.WAIT_OBJECT_0:
            raise _Failure("exit_unobserved")
        ch.trace[2] = _now()
        _remaining(end)
        if ch.challenge.acquire(False) or bytes(ch.issued) != ZERO or ch.stamp.value:
            raise _Failure("premature_challenge")
        ch.noticed.release()
        _acquire(ch.challenge, end)
        token, stamp = bytes(ch.issued), ch.stamp.value
        begin = _now()
        if (token == ZERO or not ch.trace[2] < stamp <= begin
                or _fixed_off() != b"fixed-off-fixture"):
            raise _Failure("invalid_challenge")
        ch.trace[3:6] = (stamp, begin, _now())
        ch.echo[:] = token
        _remaining(end)
        ch.reply.release()
        _acquire(ch.finish, end)
    finally:
        _api.CloseHandle(handle)  # guardian-local handle, never closed by recorder


def _guardian(ch):
    try:
        _guardian_body(ch)
    except (_Failure, *HOST_ERRORS):
        raise SystemExit(3) from None


def _transfer(primary, guardian, ch):
    # The return value belongs to guardian.sentinel's process handle table.
    # Neither PID lookup, inherited handle, SAME_ACCESS nor CLOSE_SOURCE is used.
    handle = _api.DuplicateHandle(_api.GetCurrentProcess(), primary.sentinel,
                                  guardian.sentinel, _api.SYNCHRONIZE, False, 0)
    if not handle:
        raise _Failure("no_handle")
    ch.handle.value = handle
    ch.delivery.release()
    # If delivery fails, terminating/reaping the owned guardian closes its table.


def _drive(ch, exit_request, primary, guardian, start_begin):
    _acquire(ch.armed, start_begin + START_NS)
    arm = ch.trace[0]
    if (not start_begin <= arm <= _now() < start_begin + START_NS
            or not primary.is_alive() or not guardian.is_alive() or ch.noticed.acquire(False)):
        raise _Failure("not_armed")
    end = arm + TRIAL_NS
    requested = _now()
    _remaining(end)
    exit_request.release()
    _acquire(ch.noticed, end)
    if ch.noticed.acquire(False):
        raise _Failure("duplicate_notice")
    primary.join(_remaining(end))
    reaped = _now()
    if primary.exitcode != 0 or not guardian.is_alive() or ch.reply.acquire(False) or bytes(ch.echo) != ZERO:
        raise _Failure("loss_unverified")
    token = secrets.token_bytes(TOKEN_BYTES)
    if len(token) != TOKEN_BYTES or token == ZERO:
        raise _Failure("invalid_challenge")
    challenged = _now()
    _remaining(end)
    ch.stamp.value = challenged
    ch.issued[:] = token
    ch.challenge.release()
    _acquire(ch.reply, end)
    received = _now()
    if not guardian.is_alive() or bytes(ch.echo) != token:
        raise _Failure("reply_unverified")
    trace = tuple(ch.trace)
    ch.finish.release()
    guardian.join(_remaining(end))
    guardian_reaped = _now()
    if guardian.exitcode != 0 or ch.reply.acquire(False) or ch.noticed.acquire(False):
        raise _Failure("guardian_unverified")
    return _validate(trace, requested, reaped, challenged, received, guardian_reaped)


def _cleanup(child, role, report):
    try:
        return _dispose(child, role, report)
    except HOST_ERRORS:
        return False


def run_trial():
    report = dict(result="not_ready", reason="unsupported_host",
                  scope="ordinary_windows_sibling_processes_fixed_off_fixture",
                  primary_reaped=False, guardian_reaped=False, primary_exitcode=None,
                  guardian_exitcode=None, kernel_exit_witness=False,
                  guardian_responded_after_primary_reap=False, synthetic_off=False,
                  vm_touched=False, source_authenticated=False, shutdown_confirmed=False,
                  launch_authorized=False, stop_authorized=False, isolation_verified=False,
                  qualification_ready=False, elapsed=None)
    if not _supported():
        return report
    primary = guardian = elapsed = None
    # spawn can raise after native process creation but before exposing a sentinel.
    # Never infer cleanup of a partially started child from a missing Python PID.
    start_uncertain = False
    try:
        start = _now()
        ctx = mp.get_context("spawn")
        ready, exit_request = ctx.Semaphore(0), ctx.Semaphore(0)
        ch = _Channel(ctx)
        primary = ctx.Process(target=_primary, args=(ready, exit_request))
        _remaining(start + START_NS)
        start_uncertain = True
        primary.start()
        start_uncertain = False
        _acquire(ready, start + START_NS)
        guardian = ctx.Process(target=_guardian, args=(ch,))
        _remaining(start + START_NS)
        start_uncertain = True
        guardian.start()
        start_uncertain = False
        _remaining(start + START_NS)
        _transfer(primary, guardian, ch)
        elapsed = _drive(ch, exit_request, primary, guardian, start)
    except _Failure as failure:
        report["reason"] = str(failure)
    except HOST_ERRORS:
        report["reason"] = "host_error"
    finally:
        try:
            first = _cleanup(primary, "primary", report)
        finally:
            second = _cleanup(guardian, "guardian", report)
    if start_uncertain or not (first and second):
        report["reason"] = "cleanup_unverified"
    elif elapsed is not None:
        if all(report[r + "_reaped"] is True and type(report[r + "_exitcode"]) is int
               and report[r + "_exitcode"] == 0 for r in ("primary", "guardian")):
            report.update(result="observed_for_review", reason=None, kernel_exit_witness=True,
                          guardian_responded_after_primary_reap=True, synthetic_off=True,
                          elapsed=elapsed)
        else:
            report["reason"] = "exit_unverified"
    return report


def main():
    if len(sys.argv) != 1:
        print("invalid arguments", file=sys.stderr)
        return 2
    report = run_trial()
    print(json.dumps(report, sort_keys=True, separators=(",", ":")))
    return int(report["result"] != "observed_for_review")


if __name__ == "__main__":
    raise SystemExit(main())

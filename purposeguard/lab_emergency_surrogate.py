"""Fixed ordinary-Linux sibling-process rehearsal. No VM query or actuator.

The recorder owns two benign child processes. The guardian polls a kernel
pidfd for its sibling; the recorder separately reaps that primary and issues
a new challenge. Both 'off' observations are reads of a constant fixture.
The result does not cover recorder death, a real VM or a Windows session.
"""
import json
import multiprocessing as mp
import os
import select
import signal
import sys
import threading
import time

from .lab_supervisor_surrogate import _dispose

S = 1_000_000_000
START_NS, TRIAL_NS, CHILD_S = 5 * S, 3 * S, 10
HOST_ERRORS = (OSError, RuntimeError, ValueError, AssertionError, OverflowError)


class _Failure(Exception):
    """Fixed, local reasons only."""


def _supported():
    return (sys.platform == "linux" and hasattr(os, "pidfd_open")
            and os.geteuid() != 0 and threading.active_count() == 1
            and signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL)


def _remaining(end):
    left = end - time.monotonic_ns()
    if left <= 0:
        raise _Failure("deadline")
    return left / S


def _acquire(sem, end):
    if not sem.acquire(timeout=_remaining(end)):
        raise _Failure("deadline")
    _remaining(end)


def _off_fixture():
    # Deliberately not a controller, external input, or an observed VM state.
    return b"PG-0019:fixed-off"


class _Channel:
    def __init__(self, ctx):
        for name in ("primary_ready", "exit_primary", "guardian_ready",
                     "noticed", "challenge", "replied", "finish"):
            setattr(self, name, ctx.Semaphore(0))
        self.token = ctx.RawValue("q", 0)
        self.trace = ctx.RawArray("q", 6)


def _primary(ch):
    try:
        ch.primary_ready.release()
        if not ch.exit_primary.acquire(timeout=CHILD_S):
            raise SystemExit(3)
    except HOST_ERRORS:
        raise SystemExit(3) from None


def _guardian_body(ch, fd):
    poll = select.poll()
    poll.register(fd, select.POLLIN)
    arm = time.monotonic_ns()
    end = arm + TRIAL_NS
    if poll.poll(0) or _off_fixture() != b"PG-0019:fixed-off":
        raise _Failure("preflight")
    ch.trace[0], ch.trace[1] = arm, time.monotonic_ns()
    ch.guardian_ready.release()
    # Withhold parent reap until noticed, so HUP from reaping is not needed.
    events = poll.poll(max(1, int(_remaining(end) * 1000)))
    if events != [(fd, select.POLLIN)]:
        raise _Failure("exit_unobserved")
    ch.trace[2] = time.monotonic_ns()
    _remaining(end)
    if ch.challenge.acquire(False) or ch.token.value != 0:
        raise _Failure("premature_challenge")
    ch.noticed.release()
    _acquire(ch.challenge, end)
    echo = ch.token.value
    begin = time.monotonic_ns()
    if not ch.trace[2] < echo <= begin or _off_fixture() != b"PG-0019:fixed-off":
        raise _Failure("invalid_challenge")
    ch.trace[3:6] = (echo, begin, time.monotonic_ns())
    _remaining(end)
    ch.replied.release()
    _acquire(ch.finish, end)


def _guardian(ch, fd):
    try:
        _guardian_body(ch, fd)
    except (_Failure, *HOST_ERRORS):
        raise SystemExit(3) from None


def _validate(trace, requested, reaped, challenged, received, guardian_reaped):
    arm, pre, loss, echo, begin, off = trace
    stamps = (*trace, requested, reaped, challenged, received, guardian_reaped)
    if (not all(type(v) is int and 0 < v < 2**63 for v in stamps)
            or not arm <= pre <= requested < loss <= reaped < challenged
            or echo != challenged
            or not challenged <= begin <= off <= received <= guardian_reaped < arm + TRIAL_NS):
        raise _Failure("chronology")
    return {"exit_request_ns": requested-arm, "exit_observed_ns": loss-arm,
            "primary_reaped_ns": reaped-arm, "challenge_ns": challenged-arm,
            "surrogate_off_begin_ns": begin-arm, "surrogate_off_end_ns": off-arm,
            "reply_observed_ns": received-arm, "guardian_reaped_ns": guardian_reaped-arm}


def _drive(ch, primary, guardian, start_end):
    _acquire(ch.guardian_ready, start_end)
    arm = ch.trace[0]
    if (not 0 < arm <= time.monotonic_ns() < start_end
            or not primary.is_alive() or not guardian.is_alive()):
        raise _Failure("not_armed")
    end = arm + TRIAL_NS
    requested = time.monotonic_ns()
    _remaining(end)
    ch.exit_primary.release()
    _acquire(ch.noticed, end)
    primary.join(_remaining(end))
    reaped = time.monotonic_ns()
    if primary.exitcode != 0 or not guardian.is_alive() or ch.replied.acquire(False):
        raise _Failure("loss_unverified")
    challenged = time.monotonic_ns()
    _remaining(end)
    ch.token.value = challenged
    ch.challenge.release()
    _acquire(ch.replied, end)
    received = time.monotonic_ns()
    if not guardian.is_alive():
        raise _Failure("reply_unverified")
    trace = tuple(ch.trace)
    ch.finish.release()
    guardian.join(_remaining(end))
    guardian_reaped = time.monotonic_ns()
    if guardian.exitcode != 0 or ch.replied.acquire(False):
        raise _Failure("guardian_unverified")
    return _validate(trace, requested, reaped, challenged, received, guardian_reaped)


def run_trial():
    report = dict(result="not_ready", reason="unsupported_host",
                  scope="ordinary_linux_sibling_processes_fixed_off_fixture",
                  primary_reaped=False, guardian_reaped=False, primary_exitcode=None,
                  guardian_exitcode=None, kernel_exit_witness=False,
                  guardian_responded_after_primary_reap=False, synthetic_off=False,
                  vm_touched=False, source_authenticated=False, shutdown_confirmed=False,
                  launch_authorized=False, stop_authorized=False, qualification_ready=False,
                  elapsed=None)
    if not _supported():
        return report
    primary = guardian = fd = elapsed = None
    clean = True
    try:
        start_end = time.monotonic_ns() + START_NS
        ctx = mp.get_context("fork")
        ch = _Channel(ctx)
        primary = ctx.Process(target=_primary, args=(ch,))
        primary.start()
        # The fixed owned primary is not yet joined or polled. No external PID.
        fd = os.pidfd_open(primary.pid)
        _acquire(ch.primary_ready, start_end)
        guardian = ctx.Process(target=_guardian, args=(ch, fd))
        guardian.start()
        elapsed = _drive(ch, primary, guardian, start_end)
    except _Failure as error:
        report["reason"] = str(error)
    except HOST_ERRORS:
        report["reason"] = "host_error"
    finally:
        def dispose(child, role):
            try:
                return _dispose(child, role, report)
            except HOST_ERRORS:
                return False

        # Control-flow exceptions must not skip the second owned handle or fd.
        try:
            clean = dispose(primary, "primary")
        finally:
            try:
                clean = dispose(guardian, "guardian") and clean
            finally:
                if fd is not None:
                    try:
                        os.close(fd)
                    except OSError:
                        clean = False
    if not clean:
        report["reason"] = "cleanup_unverified"
    elif elapsed is not None and all(report[r + "_reaped"] and report[r + "_exitcode"] == 0
                                     for r in ("primary", "guardian")):
        report.update(result="observed_for_review", reason=None, kernel_exit_witness=True,
                      guardian_responded_after_primary_reap=True, synthetic_off=True,
                      elapsed=elapsed)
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

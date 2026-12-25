"""Two fixed ordinary-Linux process-supervision trials; never controls a VM.

Both processes are trusted, inert children of this foreground guardian.
Only the guardian's monotonic observations and the children's owned process
handles are used. The measured stop interval is not a scheduling guarantee.
"""
import json
import multiprocessing as mp
import os
import signal
import sys
import time


MS = 1_000_000
START_NS = 5_000 * MS
RESERVE_NS = 500 * MS
LATEST_TRIGGER_NS = 1_000 * MS
HARD_NS = 3_000 * MS
POLL_NS = 10 * MS
SELF_EXPIRY_S = 12
TRIALS = ("producer_exit", "reserve")
HOST_ERRORS = (OSError, RuntimeError, ValueError, AssertionError, OverflowError)


class _Failure(Exception):
    """Contains only a constant, local diagnostic."""


def _target_main(ready):
    ready.release()
    time.sleep(SELF_EXPIRY_S)
    raise SystemExit(3)  # unexpected natural expiry is never the expected stop


def _producer_main(ready, exit_request):
    ready.release()
    if not exit_request.acquire(timeout=SELF_EXPIRY_S):
        raise SystemExit(3)


def _linux_nonroot():
    return sys.platform == "linux" and os.geteuid() != 0


def _report(trial):
    return dict(trial=trial, result="not_ready", reason="unverified",
                target_ready=False, producer_ready=False,
                target_alive_at_trigger=None, producer_alive_at_trigger=None,
                trigger_elapsed_ms=None, stop_elapsed_ms=None, reap_elapsed_ms=None,
                producer_request_elapsed_ms=None, producer_reap_elapsed_ms=None,
                target_stop_sent=False, target_exitcode=None, producer_exitcode=None,
                target_reaped=False, producer_reaped=False, vm_touched=False,
                launch_authorized=False, stop_authorized=False, qualification_ready=False)


def _ordered_clock(previous=None):
    def read():
        nonlocal previous
        now = time.monotonic_ns()
        if previous is not None and now < previous:
            raise _Failure("clock_regressed")
        previous = now
        return now
    return read


def _remaining(end, reason, clock):
    ns = end - clock()
    if ns <= 0:
        raise _Failure(reason)
    return ns


def _join_before(process, end, reason, clock):
    process.join(_remaining(end, reason, clock) / 1e9)
    code = process.exitcode
    observed = clock()
    if code is None or observed >= end:
        raise _Failure(reason)
    return code, observed


def _request_producer_exit(producer, exit_request, report, arm, end, clock):
    if not producer.is_alive():
        raise _Failure("premature_exit")
    _remaining(end, "producer_exit_unverified", clock)
    exit_request.release()
    # Record observed return and later observed reap, not asserted causation.
    requested = clock()
    report["producer_request_elapsed_ms"] = (requested - arm) // MS
    code, reaped = _join_before(producer, end, "producer_exit_unverified", clock)
    report.update(producer_reaped=True, producer_exitcode=code,
                  producer_reap_elapsed_ms=(reaped - arm) // MS)
    if code != 0:
        raise _Failure("producer_exit_unverified")


def _drive(target, producer, exit_request, report, arm, clock=None):
    """Use only the exact two ready, owned children; never accept external IDs."""
    if clock is None:
        clock = _ordered_clock(arm)
    latest, hard = arm + LATEST_TRIGGER_NS, arm + HARD_NS
    if not target.is_alive() or not producer.is_alive():
        raise _Failure("premature_exit")
    if report["trial"] == "producer_exit":
        _request_producer_exit(producer, exit_request, report, arm, latest, clock)
    else:
        while True:
            if not target.is_alive() or not producer.is_alive():
                raise _Failure("premature_exit")
            now = clock()
            if now >= arm + RESERVE_NS:
                break
            time.sleep(min(POLL_NS, arm + RESERVE_NS - now) / 1e9)

    producer_live = producer.is_alive()
    target_live = target.is_alive()
    trigger = clock()
    earliest = arm + (RESERVE_NS if report["trial"] == "reserve" else 0)
    if not earliest <= trigger < latest:
        raise _Failure("trigger_outside_window")
    if not target_live or producer_live != (report["trial"] == "reserve"):
        raise _Failure("trigger_state_unverified")
    report.update(target_alive_at_trigger=target_live, producer_alive_at_trigger=producer_live,
                  trigger_elapsed_ms=(trigger - arm) // MS)
    if not target.is_alive() or producer.is_alive() != producer_live:
        raise _Failure("target_stop_unverified")
    _remaining(hard, "target_stop_unverified", clock)
    target.terminate()
    report["target_stop_sent"] = True  # call returned, not proof of causation
    stopped = clock()
    if stopped >= hard:
        raise _Failure("target_stop_unverified")
    report["stop_elapsed_ms"] = (stopped - arm) // MS
    code, reaped = _join_before(target, hard, "target_stop_unverified", clock)
    report.update(target_exitcode=code, target_reaped=True, reap_elapsed_ms=(reaped - arm) // MS)
    if code != -signal.SIGTERM:
        raise _Failure("target_stop_unverified")
    if report["trial"] == "reserve":
        _request_producer_exit(producer, exit_request, report, arm, hard, clock)


def _dispose(process, role, report):
    """Try each independent cleanup step, even after a failed signal or wait."""
    if process is None:
        return True
    clean = True
    try:
        started = process.pid is not None  # no numeric ID is acted upon
    except HOST_ERRORS:
        started, clean = True, False
    if started:
        for method, wait in ((None, 0), ("terminate", 0.35), ("kill", 0.5)):
            try:
                if method is not None and process.exitcode is None:
                    clean = False  # emergency cleanup is not trial success
                    getattr(process, method)()
            except HOST_ERRORS:
                clean = False
            try:
                process.join(wait)
                code = process.exitcode
                if code is not None:
                    report[role + "_reaped"] = True
                    report[role + "_exitcode"] = code
                    break
            except HOST_ERRORS:
                clean = False
        else:
            clean = False
    try:
        process.close()
    except HOST_ERRORS:
        clean = False
    return clean


def run_trial(trial):
    if type(trial) is not str or trial not in TRIALS:
        return dict(_report("invalid"), reason="invalid_trial")
    report = _report(trial)
    if not _linux_nonroot():
        report["reason"] = "unsupported_host"
        return report
    target = producer = None
    completed = False
    try:
        clock = _ordered_clock()
        start_end = clock() + START_NS
        ctx = mp.get_context("spawn")
        target_ready, producer_ready, exit_request = (ctx.Semaphore(0) for _ in range(3))
        target = ctx.Process(target=_target_main, args=(target_ready,), daemon=True)
        producer = ctx.Process(target=_producer_main, args=(producer_ready, exit_request), daemon=True)
        for child in (target, producer):
            _remaining(start_end, "startup_timeout", clock)
            child.start()
        for role, child, ready in (("target", target, target_ready), ("producer", producer, producer_ready)):
            if not ready.acquire(timeout=_remaining(start_end, "startup_timeout", clock) / 1e9):
                raise _Failure("startup_timeout")
            if not child.is_alive():
                raise _Failure("premature_exit")
            _remaining(start_end, "startup_timeout", clock)
            report[role + "_ready"] = True
        arm = clock()
        if arm >= start_end:
            raise _Failure("startup_timeout")
        _drive(target, producer, exit_request, report, arm, clock)
        completed = True
    except _Failure as error:
        report["reason"] = str(error)
    except HOST_ERRORS:
        report["reason"] = "host_error"
    finally:
        target_clean = producer_clean = False
        try:
            try:
                target_clean = _dispose(target, "target", report)
            except HOST_ERRORS:
                pass
        finally:
            # Even an unexpected failure disposing the target must not skip
            # the independent cleanup attempt on the other owned child.
            try:
                producer_clean = _dispose(producer, "producer", report)
            except HOST_ERRORS:
                pass
    if completed and target_clean and producer_clean:
        report.update(result="observed_for_review", reason=trial)
    elif completed:
        report["reason"] = "cleanup_unverified"
    # Otherwise retain the original failure and report the separate reap evidence.
    return report


def main():
    if len(sys.argv) != 1:
        print("invalid arguments", file=sys.stderr)
        return 2
    trials = []
    for trial in TRIALS:
        trials.append(run_trial(trial))
        if trials[-1]["result"] != "observed_for_review":
            break  # don't start more children after an unverified first trial
    print(json.dumps(dict(scope="ordinary_linux_owned_processes_only", trials=trials),
                     sort_keys=True, separators=(",", ":")))
    return 0 if len(trials) == 2 and trials[-1]["result"] == "observed_for_review" else 1


if __name__ == "__main__":
    raise SystemExit(main())

"""Rehearse loss of one read-only producer while a disposable VM stays off.

No VM lifecycle command or guest workload is available here. The foreground
guardian owns the clock and its one worker. A clean result is an observation
of this particular off-state exit rehearsal, never authorization to launch.
"""
import json
import multiprocessing
import sys
import time

from .lab_watchdog import CloneIdentity, Watchdog, parse_state
from .lab_watchdog_query import QueryError, query_poweroff

LIMIT = 65536
MS = 1_000_000
POLL_NS = 100 * MS
QUERY_NS = 2000 * MS
LOSS_NS = 5250 * MS


class _Failure(Exception):
    """Fixed internal reason, never controller text."""


class _Channel:
    """One producer/writer, one guardian/reader; a semaphore publishes a slot."""

    def __init__(self, ctx):
        self.request = ctx.Semaphore(0)
        self.reply = ctx.Semaphore(0)
        self.buf = ctx.RawArray("B", LIMIT)
        self.size = ctx.RawValue("i", 0)
        self.sequence = ctx.RawValue("i", -1)
        self.cancel = ctx.RawValue("b", 0)

    def publish(self, sequence, data=b""):
        if type(data) is not bytes or len(data) > LIMIT:
            raise ValueError("invalid_response")
        self.buf[:len(data)] = data
        self.size.value = len(data)
        self.sequence.value = sequence
        self.reply.release()


def _producer(channel, target):
    # No request selects an executable or operation; the sequence is fixed.
    # Each request is a single bounded semaphore acquire, not a byte stream.
    try:
        channel.publish(0)
        for sequence in (1, 2, 3):
            if not channel.request.acquire(timeout=5.0) or channel.cancel.value:
                return
            if sequence == 3:
                channel.publish(3)  # acknowledge the deliberate exit, then exit
                return
            channel.publish(sequence, query_poweroff(target))
    except QueryError as error:
        raise SystemExit(3 if str(error) == "cleanup_unverified" else 2) from None
    except Exception:
        raise SystemExit(2) from None  # no tracebacks / raw output on failure


def _ms_ceil(ns):
    return (ns + MS - 1) // MS


def _reply(channel, process, seq, deadline, clock, watch=None):
    # acquire(timeout) does not wait for an incomplete pipe frame. A slot is
    # immutable until the guardian issues the next request.
    while True:
        now = clock()
        if now >= deadline:
            raise _Failure("response_timeout")
        if watch is not None and watch.status(now // MS) == "not_ready":
            raise _Failure("watchdog_rejected")
        delay = min(deadline - now, POLL_NS) / 1e9
        if (channel.reply.acquire(timeout=delay) or
                (process.exitcode is not None and channel.reply.acquire(False))):
            ended = clock()
            if ended >= deadline:
                raise _Failure("response_timeout")
            if channel.sequence.value != seq:
                raise _Failure("response_sequence")
            size = channel.size.value
            if not (0 < size <= LIMIT if seq in (1, 2) else size == 0):
                raise _Failure("response_size")
            data = bytes(channel.buf[:size])
            ended = clock()
            if ended >= deadline:
                raise _Failure("response_timeout")
            return (data, ended)
        if process.exitcode is not None:
            raise _Failure("producer_lost")


def _request(channel, process):
    if process.exitcode is not None:
        raise _Failure("producer_lost")
    if channel.reply.acquire(False):
        raise _Failure("unsolicited_response")
    channel.request.release()


def _drive(channel, process, target, epoch, report, clock=time.monotonic_ns):
    # Clock is sampled by the guardian. Producer timing and input are not trusted.
    _reply(channel, process, 0, clock() + 5_000 * MS, clock)
    watch = Watchdog(target, epoch, clock() // MS)
    try:
        for seq, expected in ((1, "awaiting_preboot"), (2, "preboot_observed")):
            if seq == 2:
                # Leave a fresh gap between samples; never reuse the first result.
                until = clock() + 300 * MS
                while True:
                    now = clock()
                    if process.exitcode is not None:
                        raise _Failure("producer_lost")
                    if watch.status(now // MS) == "not_ready":
                        raise _Failure("watchdog_rejected")
                    if now >= until:
                        break
                    time.sleep(min(POLL_NS, until - now) / 1e9)
            start = clock()
            _request(channel, process)
            raw, end = _reply(channel, process, seq, start + QUERY_NS, clock, watch)
            status = watch.sample(epoch, seq, raw, start // MS, end // MS)
            del raw
            if status != expected:
                raise _Failure("sample_rejected")
            report["sample_ms"].append(_ms_ceil(end - start))
        fault = clock()
        if watch.status(fault // MS) != "preboot_observed":
            raise _Failure("watchdog_rejected")
        _request(channel, process)
        _reply(channel, process, 3, fault + LOSS_NS, clock, watch)
        # An ACK, EOF, or disappearance from a list is not a clean process exit.
        while process.exitcode is None:
            now = clock()
            if now >= fault + LOSS_NS or watch.status(now // MS) == "not_ready":
                raise _Failure("loss_timeout")
            process.join(min(POLL_NS, fault + LOSS_NS - now) / 1e9)
        end = clock()
        if (end >= fault + LOSS_NS or watch.status(end // MS) == "not_ready"
                or process.exitcode != 0 or channel.reply.acquire(False)):
            raise _Failure("loss_unverified")
        watch.session_lost()
        if watch.status(end // MS) != "not_ready" or watch.reason != "session_lost":
            raise _Failure("loss_unverified")
        report["exit_request_to_detection_ms"] = _ms_ceil(end - fault)
        report["expected_exit_observed"] = True
    finally:
        watch.session_lost()  # release no authority, including on error


def _cleanup(channel, process):
    # Each exact-handle step is independent: an error waking or joining the
    # worker must not silently skip later cleanup. No PID or tree lookup.
    clean = True
    errors = (OSError, RuntimeError, ValueError, AssertionError, OverflowError)
    try:
        channel.cancel.value = 1
    except errors:
        clean = False
    try:
        channel.request.release()
    except errors:
        clean = False
    deadline = time.monotonic_ns() + 3000 * MS
    try:
        process.join(3.0)  # let the query adapter finish its own bounded cleanup
    except errors:
        clean = False
        try:
            if process.exitcode is None:
                time.sleep(max(0, deadline - time.monotonic_ns()) / 1e9)
        except errors:
            pass
    try:
        if process.exitcode is not None:
            return clean and process.exitcode != 3
    except errors:
        pass
    # Forced cleanup never passes: a controller query may have been in flight.
    try:
        process.terminate()
    except errors:
        pass
    try:
        process.join(0.5)
    except errors:
        pass
    return False


def _report():
    return {"trial": "powered_off_producer_exit_v1", "result": "not_ready",
            "reason": "unverified", "watchdog": "not_ready",
            "sample_ms": [], "expected_exit_observed": False,
            "exit_request_to_detection_ms": None, "producer_cleanly_reaped": False,
            "final_poweroff_observed": False, "launch_authorized": False}


def _windows_host():
    return sys.platform == "win32"


def run_rehearsal(target, epoch):
    """Run only the fixed two-observation producer-exit rehearsal."""
    report = _report()
    try:
        if type(target) is not CloneIdentity:
            raise ValueError("invalid_binding")
        target = CloneIdentity(target.name, target.vm_uuid, target.disk_uuid)
        Watchdog(target, epoch, 0)  # revalidate the binding before side effects
    except (AttributeError, ValueError):
        report["reason"] = "invalid_binding"
        return report
    if not _windows_host():
        report["reason"] = "unsupported_host"
        return report
    process = None
    try:
        try:
            ctx = multiprocessing.get_context("spawn")
        except (OSError, RuntimeError, ValueError):
            raise _Failure("startup_unverified") from None
        channel = _Channel(ctx)
        process = ctx.Process(target=_producer, args=(channel, target), daemon=True)
        try:
            process.start()
        except (OSError, RuntimeError, ValueError):
            # A failed spawn may not expose a handle. No request was issued;
            # never search for a child by process name or claim it was reaped.
            if process.pid is not None:
                _cleanup(channel, process)
            raise _Failure("startup_unverified") from None
        try:
            _drive(channel, process, target, epoch, report)
        finally:
            reaped = _cleanup(channel, process)
            report["producer_cleanly_reaped"] = reaped and process.exitcode == 0
            if not reaped:
                raise _Failure("cleanup_unverified")
        if not report["expected_exit_observed"] or not report["producer_cleanly_reaped"]:
            raise _Failure("cleanup_unverified")
        begin = time.monotonic_ns()
        off = parse_state(query_poweroff(target), target) == "poweroff"
        if not off or time.monotonic_ns() - begin >= QUERY_NS:
            raise _Failure("final_state_unverified")
        report.update(result="observed_for_review", reason="expected_producer_exit",
                      final_poweroff_observed=True)
    except _Failure as exc:
        report["reason"] = str(exc)
    except QueryError as error:
        report["reason"] = ("cleanup_unverified" if str(error) == "cleanup_unverified"
                            else "final_state_unverified")
    except ValueError:
        report["reason"] = "final_state_unverified"
    except (OSError, RuntimeError):
        report["reason"] = "host_error"
    finally:
        try:
            if process is not None and process.pid is not None and process.exitcode is not None:
                process.close()
        except (OSError, RuntimeError, ValueError):
            report.update(result="not_ready", reason="cleanup_unverified",
                          producer_cleanly_reaped=False)
    return report


def _binding(data):
    def unique(items):
        if len(items) != len(dict(items)):
            raise ValueError("invalid_input")
        return dict(items)
    if not data or len(data) > 1024:
        raise ValueError("invalid_input")
    obj = json.loads(data.decode("utf-8"), object_pairs_hook=unique)
    if (type(obj) is not dict or set(obj) != {"name", "vm_uuid", "disk_uuid", "epoch"}
            or any(type(v) is not str for v in obj.values())):
        raise ValueError("invalid_input")
    target = CloneIdentity(obj["name"], obj["vm_uuid"], obj["disk_uuid"])
    Watchdog(target, obj["epoch"], 0)
    return target, obj["epoch"]


def main():
    # The one closed input record is read before arming, not part of a trial.
    try:
        if len(sys.argv) != 1 or sys.stdin.isatty():
            raise ValueError("invalid_input")
        target, epoch = _binding(sys.stdin.buffer.read(1025))
    except (ValueError, RecursionError, OSError):
        print('{"result":"not_ready","reason":"invalid_input","launch_authorized":false}')
        return 2
    report = run_rehearsal(target, epoch)
    print(json.dumps(report, sort_keys=True, separators=(",", ":")))
    return 0 if report["result"] == "observed_for_review" else 1


if __name__ == "__main__":
    raise SystemExit(main())

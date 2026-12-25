"""Offline review of one reserve-to-stop segment. No clocks, I/O or controller.

Inputs assert nanosecond readings in one host monotonic clock domain. The arm,
clone and epochs must come independently from the preregistration. Role labels
do not authenticate observers. This reviews neither continuous supervision nor
the cause of an off observation. Replaying an identical segment gives the same
historical answer; callers must not count that as another independent trial.
"""
from dataclasses import dataclass

from .lab_running_review import STOP_RESERVE_MS
from .lab_watchdog import (
    CloneIdentity, DEADLINE_MS, FRESH_MS, MAX_QUERY_MS, MIN_SPACING_MS,
    _tick_value, _uuid, parse_state,
)

_MS = 1_000_000
_STOP = STOP_RESERVE_MS * _MS
_HARD = DEADLINE_MS * _MS
_LEAD = 10_000 * _MS
_STAGES = (("reserve_tick", "guardian"), ("running_query", "dispatcher"),
           ("graceful_dispatch", "dispatcher"), ("off_query", "observer"))


@dataclass(frozen=True, slots=True)
class Event:
    """Caller-supplied stage record, never an instruction or capability."""
    kind: str
    source: str
    target: CloneIdentity
    epochs: tuple
    seq: int
    begin_ns: int
    end_ns: int
    value: object = None
    armed_ns: int = None


def _identity(target):
    if type(target) is not CloneIdentity:
        return None
    # Validate exact primitive fields before equality, also for the expected ID.
    name, vm, disk = target.name, target.vm_uuid, target.disk_uuid
    if (type(name) is not str or len(name) != len("PurposeGuard-Qualification-0000")
            or not _uuid(vm) or not _uuid(disk)):
        return None
    return CloneIdentity(name, vm, disk)


def _evaluate(target, epochs, arm, events, now):
    bound = _identity(target)
    if (bound is None or not all(_uuid(x) for x in epochs)
            or len({*epochs, bound.vm_uuid, bound.disk_uuid}) != 4
            or not _tick_value(arm) or not _tick_value(arm + _HARD)):
        return "invalid_arm"
    if type(events) is not tuple or len(events) != len(_STAGES):
        return "incomplete_segment"
    if not _tick_value(now) or not arm <= now < arm + _HARD:
        return "invalid_review_clock"
    for seq, (event, (kind, source)) in enumerate(zip(events, _STAGES), 1):
        if (type(event) is not Event or type(event.seq) is not int or event.seq != seq
                or type(event.kind) is not str or event.kind != kind
                or type(event.source) is not str or event.source != source):
            return "invalid_stage"
        if (type(event.epochs) is not tuple or len(event.epochs) != 2
                or any(type(x) is not str for x in event.epochs) or event.epochs != epochs
                or not _tick_value(event.armed_ns) or event.armed_ns != arm
                or _identity(event.target) != bound):
            return "wrong_binding"
        if (not _tick_value(event.begin_ns) or not _tick_value(event.end_ns)
                or not arm <= event.begin_ns <= event.end_ns <= now):
            return "invalid_interval"
    tick, running, dispatch, off = events
    deadline = arm + _STOP
    if (tick.value is not None or tick.begin_ns != tick.end_ns
            or not deadline - _LEAD <= tick.end_ns < deadline):
        return "outside_lead_window"
    if not (tick.end_ns <= running.begin_ns < running.end_ns < dispatch.begin_ns
            <= dispatch.end_ns < off.begin_ns < off.end_ns):
        return "out_of_order"
    if type(dispatch.value) is not tuple or len(dispatch.value) != 2:
        return "invalid_dispatch"
    # A pre-call timestamp is not evidence of submission. submitted is sampled
    # AFTER successful controller process creation, before waiting for its exit.
    submitted, rc = dispatch.value
    if (not _tick_value(submitted) or not dispatch.begin_ns < submitted <= dispatch.end_ns
            or submitted > deadline or type(rc) is not int or rc != 0):
        return "invalid_dispatch"
    if (running.begin_ns - tick.end_ns >= FRESH_MS * _MS
            or submitted - running.begin_ns >= FRESH_MS * _MS
            or now - off.begin_ns >= FRESH_MS * _MS
            or off.begin_ns - running.begin_ns < MIN_SPACING_MS * _MS):
        return "stale_or_unspaced"
    for event, expected in ((running, "running"), (off, "poweroff")):
        if event.end_ns - event.begin_ns >= MAX_QUERY_MS * _MS:
            return "query_timeout"
        try:
            if parse_state(event.value, bound) != expected:
                return "unexpected_state"
        except ValueError:
            return "invalid_observation"
    return (submitted - arm, dispatch.end_ns - arm, off.end_ns - arm)


def review_dispatch(target, run_epoch, review_epoch, armed_ns, events, reviewed_ns):
    """Review only a fixed reserve trial; no stop request is generated.

    reviewed_ns is the original independent handoff sample, not the date a
    historical record is replayed. A timely submission with a later successful
    command return is possible. Neither one is proof the guest received a
    signal. A separate later exact off query is required.
    """
    try:
        result = _evaluate(target, (run_epoch, review_epoch), armed_ns, events, reviewed_ns)
    except (AttributeError, ValueError):
        result = "invalid_record"
    ok = type(result) is tuple
    return {
        "disposition": "within_bounds_for_review" if ok else "not_ready",
        "reason": None if ok else result, "scope": "supplied_reserve_segment_only",
        "dispatch_upper_bound_elapsed_ns": result[0] if ok else None,
        "controller_return_elapsed_ns": result[1] if ok else None,
        "off_observed_elapsed_ns": result[2] if ok else None,
        "vm_touched": False, "source_authenticated": False, "shutdown_confirmed": False,
        "launch_authorized": False, "stop_authorized": False, "qualification_ready": False,
    }

"""Review supplied shutdown observations for one frozen disposable clone, offline.

The caller supplies the original run epoch, arm time and trigger, an independent
review epoch, ordered events and a single monotonic time base. Each event
explicitly supplies the pair (run_epoch, review_epoch). None of these
assertions (including who observed an event) is authenticated here. This model
has no clock or controller and cannot start, select, issue or authorize a stop.
An off-state observation after a reported stop does not prove causation.
"""
from .lab_watchdog import (
    CloneIdentity, DEADLINE_MS, FRESH_MS, MAX_QUERY_MS, MIN_SPACING_MS,
    _tick_value, _uuid, parse_state,
)

_STOP_TRIGGER_MS = 240_000


def _identity(target):
    """Revalidate the supplied binding; never compare opaque or partial objects."""
    if type(target) is not CloneIdentity:
        raise ValueError("invalid_identity")
    return CloneIdentity(*(getattr(target, k, None) for k in ("name", "vm_uuid", "disk_uuid")))


class ShutdownReview:
    """A serialized, single-trigger evidence review. Errors latch in this instance."""

    def __init__(self, target, run_epoch, review_epoch, armed_ms, trigger_ms):
        self._target = _identity(target)
        if (not _uuid(run_epoch) or not _uuid(review_epoch)
                or len({self._target.vm_uuid, self._target.disk_uuid, run_epoch, review_epoch}) != 4
                or not _tick_value(armed_ms) or not _tick_value(trigger_ms)
                or not _tick_value(armed_ms + DEADLINE_MS)
                or not 0 <= trigger_ms - armed_ms <= _STOP_TRIGGER_MS):
            raise ValueError("invalid_review_binding")
        self._epochs = (run_epoch, review_epoch)
        self._armed = armed_ms
        self._now = self._fresh_since = self._last_event = trigger_ms
        self._last_start = None
        self._seq = 0
        self._phase, self._reason = "awaiting_revalidation", None
        self._saw_stopping = False

    def _fail(self, reason):
        if self._reason is None:
            self._reason = reason
        self._phase = "not_ready"
        return self._phase

    def status(self, now_ms):
        """An independent caller tick is required even when no event arrives."""
        if self._phase == "not_ready":
            return self._phase
        if not _tick_value(now_ms) or now_ms < self._now:
            return self._fail("invalid_clock")
        self._now = now_ms
        if now_ms - self._armed >= DEADLINE_MS:
            return self._fail("deadline")
        if now_ms - self._fresh_since >= FRESH_MS:
            return self._fail("stale")
        return self._phase

    def _accept_header(self, epoch, seq, required):
        if self._phase != required:
            self._fail("unexpected_phase")
            return False
        if (type(epoch) is not tuple or len(epoch) != 2 or any(type(x) is not str for x in epoch)
                or epoch != self._epochs or type(seq) is not int or seq != self._seq + 1):
            self._fail("wrong_epoch_or_sequence")
            return False
        return True

    def _query(self, epoch, seq, raw, started_ms, finished_ms, required):
        if not self._accept_header(epoch, seq, required):
            return None
        if (not _tick_value(started_ms) or not _tick_value(finished_ms)
                or not self._last_event <= started_ms < finished_ms):
            self._fail("invalid_clock")
            return None
        if self._last_start is not None and (
                started_ms <= self._last_event or started_ms - self._last_start < MIN_SPACING_MS):
            self._fail("overlap_or_spacing")
            return None
        if self.status(finished_ms) == "not_ready":
            return None
        if finished_ms - started_ms >= MAX_QUERY_MS:
            self._fail("query_timeout")
            return None
        try:
            state = parse_state(raw, self._target)
        except ValueError:
            # Never retain the raw observation, identifiers or diagnostic text.
            self._fail("invalid_observation")
            return None
        self._seq, self._fresh_since, self._last_start = seq, started_ms, started_ms
        self._last_event = finished_ms
        return state

    def revalidate(self, epoch, seq, raw, started_ms, finished_ms):
        """First fresh observation, never a run status, receipt or running-list absence."""
        state = self._query(epoch, seq, raw, started_ms, finished_ms, "awaiting_revalidation")
        if state == "running":
            self._phase = "running_revalidated"
        elif state == "poweroff":
            self._phase = "already_off_for_review"
        elif state is not None:
            return self._fail("unexpected_state")
        return self._phase

    def note_stop_issued(self, epoch, seq, now_ms, *, observed_target=None):
        """Record an external assertion for the revalidated target; do not act."""
        if not self._accept_header(epoch, seq, "running_revalidated"):
            return self._phase
        if not _tick_value(now_ms) or now_ms <= self._last_event:
            return self._fail("invalid_clock")
        if self.status(now_ms) == "not_ready":
            return self._phase
        try:
            matches = _identity(observed_target) == self._target
        except ValueError:
            matches = False
        if not matches:
            return self._fail("stop_target_mismatch")
        self._seq, self._last_event, self._phase = seq, now_ms, "stop_recorded_unverified"
        # Neither the issued assertion nor a status check renews the evidence.
        return self._phase

    def observe_poweroff(self, epoch, seq, raw, started_ms, finished_ms):
        """Fresh query after the issued assertion. Running/stopping never count as off."""
        state = self._query(epoch, seq, raw, started_ms, finished_ms, "stop_recorded_unverified")
        if state == "poweroff":
            self._phase = "poweroff_after_stop_for_review"
        elif state == "stopping":
            self._saw_stopping = True
        elif state is not None and (state != "running" or self._saw_stopping):
            return self._fail("unexpected_state")
        return self._phase

    def report(self, now_ms):
        """A redacted, time-checked disposition, never current host state or authority."""
        return {
            "disposition": self.status(now_ms), "reason": self._reason,
            "launch_authorized": False, "stop_authorized": False,
            "qualification_ready": False,
        }

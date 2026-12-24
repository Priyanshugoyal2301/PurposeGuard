"""Review supplied no-workload observations; no clock, controller or lifecycle I/O.

The guardian supplies one monotonic time domain, serial query intervals, the
externally witnessed boot boundary and (in its own trial) independent evidence
of producer exit. Nothing here authenticates those inputs. A terminal result is
historical: it is never permission to act or evidence of a subsequent shutdown.
"""
from .lab_watchdog import CloneIdentity, DEADLINE_MS, Watchdog


STOP_RESERVE_MS = 240_000
_TERMINAL = ("not_ready", "producer_loss_review", "stop_reserve_review")


class RunningReview:
    """One predeclared trial, one exact disposable clone, one original epoch."""

    def __init__(self, target, epoch, armed_ms, trial):
        if type(trial) is not str or trial not in ("producer_loss", "stop_reserve"):
            raise ValueError("invalid_trial")
        if type(target) is not CloneIdentity:
            raise ValueError("invalid_arm")
        # Revalidate/copy the binding rather than retaining the caller's object.
        try:
            bound = CloneIdentity(target.name, target.vm_uuid, target.disk_uuid)
        except (AttributeError, ValueError):
            raise ValueError("invalid_arm") from None
        self._watch = Watchdog(bound, epoch, armed_ms)
        if armed_ms + DEADLINE_MS >= 2**63:
            raise ValueError("invalid_arm")
        self._armed = armed_ms
        self._reserve = armed_ms + STOP_RESERVE_MS
        self._trigger_elapsed = None
        self._trial = trial
        self._state = "awaiting_preboot"
        self._reason = None

    def _close(self, state, reason):
        self._state, self._reason = state, reason
        return state

    def _trigger(self, state, reason, now_ms):
        self._trigger_elapsed = now_ms - self._armed
        return self._close(state, reason)

    def _accept(self, state):
        if state == "not_ready":
            return self._close(state, self._watch.reason)
        self._state = state
        return state

    def _boundary(self, now_ms, guardian_tick=False):
        if self._state in _TERMINAL:
            return self._state
        state = self._accept(self._watch.status(now_ms))
        if state == "not_ready":
            return state
        if now_ms < self._reserve:
            return None
        # A delayed tick cannot be backdated. A producer reply is not the
        # independent guardian timer, even if its timestamp equals the cutoff.
        if (now_ms == self._reserve and guardian_tick and self._trial == "stop_reserve"
                and state == "running_observed"):
            return self._trigger("stop_reserve_review", "original_reserve_reached", now_ms)
        return self._close("not_ready", "reserve_not_witnessed")

    def status(self, now_ms):
        """Independent guardian clock tick, including while a query is pending."""
        return self._boundary(now_ms, guardian_tick=True) or self._state

    def sample(self, epoch, seq, raw, started_ms, finished_ms):
        """Consume the next bound query; freshness, spacing and ordering are strict."""
        closed = self._boundary(finished_ms)
        if closed is not None:
            return closed
        return self._accept(self._watch.sample(epoch, seq, raw, started_ms, finished_ms))

    def note_boot(self, now_ms):
        """Record a separately witnessed boundary only, never a boot command."""
        closed = self._boundary(now_ms)
        if closed is not None:
            return closed
        return self._accept(self._watch.note_boot(now_ms))

    def producer_lost(self, now_ms):
        """Consume a separately witnessed exit, not a message from the producer.

        A stale heartbeat instead latches not_ready. No exit-detection latency,
        stale-poll timing bound or cancellation of an OS process is measured.
        """
        closed = self._boundary(now_ms)
        if closed is not None:
            return closed
        self._watch.session_lost()
        if self._trial == "producer_loss" and self._state == "running_observed":
            return self._trigger("producer_loss_review", "independent_loss_supplied", now_ms)
        return self._close("not_ready", "unexpected_producer_loss")

    def guardian_lost(self):
        """Latch a reported guardian/session loss; never count it as producer exit."""
        if self._state in _TERMINAL:
            return self._state
        self._watch.session_lost()
        return self._close("not_ready", "guardian_lost")

    def report(self):
        """Expose historical terminal markers only, never a cached active heartbeat."""
        summary = self._state if self._state in _TERMINAL else "in_progress"
        return {"state": summary, "reason": self._reason,
                "trigger_elapsed_ms": self._trigger_elapsed,
                "scope": "supplied_observations_only", "launch_authorized": False,
                "stop_authorized": False, "shutdown_confirmed": False,
                "source_authenticated": False, "qualified": False}

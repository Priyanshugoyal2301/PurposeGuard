"""Compose inert running and shutdown reviews of one supplied synthetic trial.

Inputs are serialized assertions in one caller-supplied clock domain. A review
marker is not an authenticated event, an action request or an observed VM
shutdown. This module has no clock, controller, process, file or network I/O.
"""
from .lab_running_review import RunningReview, STOP_RESERVE_MS
from .lab_shutdown_review import ShutdownReview, _identity
from .lab_watchdog import _tick_value, _uuid


class WatchdogHandoff:
    """Bind both review phases to one exact identity and original arming epoch."""

    def __init__(self, target, run_epoch, review_epoch, armed_ms, trial):
        self._target = _identity(target)
        self._running = RunningReview(self._target, run_epoch, armed_ms, trial)
        if (not _uuid(review_epoch)
                or review_epoch in (run_epoch, self._target.vm_uuid, self._target.disk_uuid)):
            raise ValueError("invalid_review_binding")
        self._epochs = (run_epoch, review_epoch)
        self._armed, self._trial = armed_ms, trial
        self._shutdown = None
        self._trigger_elapsed = None
        self._failure = None

    def _fail(self, reason):
        if self._failure is None:
            self._failure = reason
        return "not_ready"

    def _run_event(self, method, *args):
        if self._failure is not None:
            return "not_ready"
        if self._shutdown is not None:
            return self._fail("unexpected_phase")
        state = method(self._running, *args)
        if state == "not_ready":
            return self._fail(self._running.report()["reason"])
        if state not in ("producer_loss_review", "stop_reserve_review"):
            return state

        # Consume only the running model's historical marker. There is no
        # externally supplied trigger or replacement binding at this boundary.
        elapsed = self._running.report()["trigger_elapsed_ms"]
        if (state != self._trial + "_review" or type(elapsed) is not int
                or not 0 <= elapsed <= STOP_RESERVE_MS
                or (elapsed == STOP_RESERVE_MS) != (self._trial == "stop_reserve")):
            return self._fail("invalid_trigger")
        self._shutdown = ShutdownReview(self._target, *self._epochs, self._armed,
                                        self._armed + elapsed)
        self._trigger_elapsed = elapsed
        return state

    def _shutdown_event(self, method, now_ms, *args, **kwargs):
        if self._failure is not None:
            return "not_ready"
        if self._shutdown is None:
            return self._fail("unexpected_phase")
        state = method(self._shutdown, *args, **kwargs)
        if state == "not_ready":
            return self._fail(self._shutdown.report(now_ms)["reason"])
        return state

    def sample(self, epoch, seq, raw, started_ms, finished_ms):
        return self._run_event(RunningReview.sample, epoch, seq, raw, started_ms, finished_ms)

    def note_boot(self, now_ms):
        return self._run_event(RunningReview.note_boot, now_ms)

    def producer_lost(self, now_ms):
        return self._run_event(RunningReview.producer_lost, now_ms)

    def guardian_lost(self):
        """Any loss invalidates the integrated review, including after a marker."""
        return self._fail("guardian_lost")

    def status(self, now_ms):
        """Independent caller clock tick; only this can mark the stop reserve."""
        if self._shutdown is not None:
            return self._shutdown_event(ShutdownReview.status, now_ms, now_ms)
        return self._run_event(RunningReview.status, now_ms)

    def revalidate(self, epochs, seq, raw, started_ms, finished_ms):
        return self._shutdown_event(ShutdownReview.revalidate, finished_ms, epochs,
                                    seq, raw, started_ms, finished_ms)

    def note_stop_issued(self, epochs, seq, now_ms, *, observed_target=None):
        return self._shutdown_event(ShutdownReview.note_stop_issued, now_ms, epochs,
                                    seq, now_ms, observed_target=observed_target)

    def observe_poweroff(self, epochs, seq, raw, started_ms, finished_ms):
        return self._shutdown_event(ShutdownReview.observe_poweroff, finished_ms, epochs,
                                    seq, raw, started_ms, finished_ms)

    def report(self, now_ms):
        """Time-check a redacted review; a presentation call cannot mark reserve."""
        if (self._shutdown is None and _tick_value(now_ms)
                and now_ms == self._armed + STOP_RESERVE_MS):
            state = self._fail("reserve_not_witnessed")
        else:
            state = self.status(now_ms)
        if self._shutdown is None and state != "not_ready":
            state = "in_progress"
        return {
            "disposition": state, "reason": self._failure,
            "trigger_elapsed_ms": self._trigger_elapsed,
            "simulated_only": True, "source_authenticated": False,
            "launch_authorized": False, "stop_authorized": False,
            "shutdown_confirmed": False, "qualification_ready": False,
        }

"""Mock only. Never run the primary sibling rehearsal under discovery."""
import contextlib
import io
import json
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from purposeguard import lab_emergency_surrogate as trial


def channel():
    return SimpleNamespace(**{k: MagicMock() for k in (
        "primary_ready", "exit_primary", "guardian_ready", "noticed",
        "challenge", "replied", "finish")}, token=SimpleNamespace(value=0),
        trace=[0] * 6)


class EmergencyTests(unittest.TestCase):
    def setUp(self):
        # Linux poll is intentionally unavailable on Windows. These are mocks,
        # not a platform capability test, so supply only its fixed event bit.
        self.enterContext(patch.object(trial.select, "POLLIN", 1, create=True))

    def test_evidence_bounds_and_order(self):
        args = ((100, 101, 103, 105, 106, 106), 102, 104, 105, 107, 108)
        observed = trial._validate(*args)
        self.assertEqual(observed["exit_observed_ns"], 3)
        for index, value in ((1, 99), (1, 103), (2, 102), (2, 105), (3, 106),
                             (4, 105), (5, 106), (5, 100 + trial.TRIAL_NS)):
            changed = list(args)
            changed[index] = value
            with self.subTest(index=index, value=value), self.assertRaises(trial._Failure):
                trial._validate(*changed)
        for index, value in ((0, False), (1, 0), (2, 2**63), (3, 104), (4, 104), (5, 104)):
            changed = list(args[0])
            changed[index] = value
            with self.subTest(index=index, value=value), self.assertRaises(trial._Failure):
                trial._validate(tuple(changed), *args[1:])

    def test_child_failure_exits_without_raw_diagnostic(self):
        for worker, call in ((trial._primary, "primary_ready"), (trial._guardian, "guardian")):
            ch = channel()
            with self.subTest(worker=worker), patch.object(
                trial, "_guardian_body", side_effect=OSError("private-marker")
            ), self.assertRaises(SystemExit) as caught:
                ch.primary_ready.release.side_effect = OSError("private-marker")
                worker(ch) if call != "guardian" else worker(ch, 101)
            self.assertEqual(caught.exception.code, 3)
            self.assertNotIn("private-marker", str(caught.exception))

    def test_guardian_requires_exact_pidfd_event(self):
        for before, after in (([(8, 1)], []), ([], []), ([], [(9, 1)]),
                              ([], [(8, 16)]), ([], [(8, 1), (8, 1)])):
            ch = channel()
            p = MagicMock()
            p.poll.side_effect = (before, after)
            with patch.object(trial.select, "poll", return_value=p, create=True), self.assertRaises(
                trial._Failure
            ):
                trial._guardian_body(ch, 8)
            ch.noticed.release.assert_not_called()
            ch.replied.release.assert_not_called()

    def test_guardian_challenge_order_and_distinct_fixture_reads(self):
        ch = channel()
        ch.challenge.acquire.side_effect = (False, True)
        p = MagicMock()
        p.poll.side_effect = ([], [(8, 1)])
        def pose():
            ch.token.value = ch.trace[2] + 1
        ch.noticed.release.side_effect = pose
        with patch.object(trial.select, "poll", return_value=p, create=True), patch.object(
            trial, "_off_fixture", side_effect=(b"PG-0019:fixed-off", b"PG-0019:fixed-off")
        ) as read, patch.object(trial.time, "monotonic_ns", side_effect=range(1, 101)):
            trial._guardian_body(ch, 8)
        self.assertEqual(read.call_count, 2)
        ch.replied.release.assert_called_once()
        self.assertEqual(ch.trace[3], ch.token.value)
        self.assertGreater(ch.trace[4], ch.trace[2])

    def test_guardian_rejects_stale_challenge_before_loss_notice(self):
        ch = channel()
        ch.challenge.acquire.return_value = True
        p = MagicMock()
        p.poll.side_effect = ([], [(8, 1)])
        with patch.object(trial.select, "poll", return_value=p, create=True), self.assertRaises(
            trial._Failure
        ):
            trial._guardian_body(ch, 8)
        ch.noticed.release.assert_not_called()
        ch.replied.release.assert_not_called()

    def test_clock_budget_checked_after_wake(self):
        with patch.object(trial.time, "monotonic_ns", side_effect=(3, 5)), self.assertRaises(
            trial._Failure
        ):
            trial._acquire(MagicMock(), 5)

    def test_invalid_cli_and_unsupported_precede_spawn(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), patch.object(
            trial.sys, "argv", ["demo", "private-marker"]
        ), patch.object(trial.mp, "get_context") as ctx:
            self.assertEqual(trial.main(), 2)
            ctx.assert_not_called()
        self.assertEqual(out.getvalue(), "")
        self.assertNotIn("private-marker", err.getvalue())
        with patch.object(trial, "_supported", return_value=False), patch.object(
            trial.sys, "argv", ["demo"]
        ), contextlib.redirect_stdout(out), patch.object(trial.mp, "get_context") as ctx:
            self.assertEqual(trial.main(), 1)
            ctx.assert_not_called()
        result = json.loads(out.getvalue())
        self.assertEqual(result["reason"], "unsupported_host")
        for flag in ("vm_touched", "launch_authorized", "stop_authorized", "qualification_ready"):
            self.assertIs(result[flag], False)

    def test_sigchld_handler_must_not_reap_owned_primary(self):
        if trial.sys.platform == "linux":
            with patch.object(trial.os, "geteuid", return_value=1000), patch.object(
                trial.signal, "getsignal", return_value=trial.signal.SIG_IGN
            ):
                self.assertFalse(trial._supported())

    def _run_mock(self, stack, drive, dispose):
        ch = channel()
        first, second, ctx = MagicMock(), MagicMock(), MagicMock()
        first.pid = 234
        ctx.Process.side_effect = (first, second)
        for obj, key, opts in (
            (trial, "_supported", {"return_value": True}), (trial.mp, "get_context", {"return_value": ctx}),
            (trial, "_Channel", {"return_value": ch}), (trial, "_drive", {"side_effect": drive}),
            (trial, "_dispose", {"side_effect": dispose}), (trial.os, "pidfd_open", {"return_value": 123,
                                                                                     "create": True})
        ):
            stack.enter_context(patch.object(obj, key, **opts))
        close = stack.enter_context(patch.object(trial.os, "close"))
        return ch, first, second, close

    def test_cleanup_all_owned_handles_on_interruption(self):
        disposed = []
        def dispose(child, role, report):
            disposed.append(role)
            if role == "primary":
                raise KeyboardInterrupt()
            return True
        with contextlib.ExitStack() as stack:
            _, _, _, close = self._run_mock(stack, trial._Failure("deadline"), dispose)
            with self.assertRaises(KeyboardInterrupt):
                trial.run_trial()
            close.assert_called_once_with(123)
        self.assertEqual(disposed, ["primary", "guardian"])

    def test_failure_cleanup_cannot_turn_a_rejected_run_positive(self):
        def clean(child, role, report):
            report[role+"_reaped"] = True
            report[role+"_exitcode"] = 0
            return True
        with contextlib.ExitStack() as stack:
            self._run_mock(stack, trial._Failure("invalid_challenge"), clean)
            result = trial.run_trial()
        self.assertEqual(result["reason"], "invalid_challenge")
        self.assertIsNone(result["elapsed"])
        self.assertFalse(result["kernel_exit_witness"])

    def test_cleanup_error_can_only_downgrade(self):
        with contextlib.ExitStack() as stack:
            self._run_mock(stack, lambda *_: {}, lambda *a: False)
            result = trial.run_trial()
        self.assertEqual(result["reason"], "cleanup_unverified")
        self.assertEqual(result["result"], "not_ready")

    def test_nominal_mock_is_not_a_vm_observation(self):
        def clean(child, role, report):
            report[role+"_reaped"] = True
            report[role+"_exitcode"] = 0
            return True
        with contextlib.ExitStack() as stack:
            ch, primary, guardian, close = self._run_mock(stack, lambda *_: {"sample": 1}, clean)
            result = trial.run_trial()
            primary.start.assert_called_once()
            guardian.start.assert_called_once()
            close.assert_called_once_with(123)
        self.assertEqual(result["result"], "observed_for_review")
        self.assertIs(result["synthetic_off"], True)
        for flag in ("vm_touched", "shutdown_confirmed", "qualification_ready"):
            self.assertIs(result[flag], False)

    def test_drive_post_reap_response_and_early_response_rejection(self):
        for prefilled in (False, True):
            ch = channel()
            ch.trace[:2] = (100, 101)
            primary, guardian = MagicMock(), MagicMock()
            primary.exitcode = guardian.exitcode = 0
            def notice(*a, **kw):
                ch.trace[2] = trial.time.monotonic_ns()
                return True
            def query_after_reap():
                primary.join.assert_called_once()
                ch.trace[3:6] = (ch.token.value, trial.time.monotonic_ns(), trial.time.monotonic_ns())
            ch.noticed.acquire.side_effect = notice
            ch.challenge.release.side_effect = query_after_reap
            ch.replied.acquire.side_effect = (prefilled, True, False)
            with self.subTest(prefilled=prefilled), patch.object(
                trial.time, "monotonic_ns", side_effect=range(102, 202)
            ):
                if prefilled:
                    with self.assertRaises(trial._Failure):
                        trial._drive(ch, primary, guardian, 1000)
                    ch.challenge.release.assert_not_called()
                else:
                    result = trial._drive(ch, primary, guardian, 1000)
                    self.assertGreater(result["challenge_ns"], result["primary_reaped_ns"])
                    guardian.join.assert_called_once()

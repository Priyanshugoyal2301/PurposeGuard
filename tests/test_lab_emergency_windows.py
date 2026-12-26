"""Windows rehearsal unit tests. No real processes, VM or primary trial."""
import contextlib
import io
import json
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

from purposeguard import lab_emergency_windows as w


def channel():
    ch = SimpleNamespace(**{name: MagicMock() for name in
                            ("delivery", "armed", "noticed", "challenge", "reply", "finish")})
    ch.handle, ch.stamp = SimpleNamespace(value=1024), SimpleNamespace(value=0)
    ch.issued, ch.echo, ch.trace = bytearray(16), bytearray(16), [0] * 6
    return ch


def api():
    k = MagicMock(WAIT_TIMEOUT=258, WAIT_OBJECT_0=0, SYNCHRONIZE=0x00100000)
    k.GetCurrentProcess.return_value = -1
    return k


class WindowsEmergencyTests(unittest.TestCase):
    def test_cli_rejects_extra_args_without_initializing(self):
        out, err = io.StringIO(), io.StringIO()
        with patch.object(w.sys, "argv", ["trial", "private-marker"]), patch.object(
            w, "run_trial"
        ) as run, contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(w.main(), 2)
        run.assert_not_called()
        self.assertEqual((out.getvalue(), err.getvalue()), ("", "invalid arguments\n"))

    def test_unsupported_fails_closed_before_creating_children(self):
        out = io.StringIO()
        with patch.object(w, "_supported", return_value=False), patch.object(
            w.sys, "argv", ["trial"]
        ), patch.object(w.mp, "get_context") as ctx, contextlib.redirect_stdout(out):
            self.assertEqual(w.main(), 1)
        ctx.assert_not_called()
        r = json.loads(out.getvalue())
        self.assertEqual((r["result"], r["reason"], r["elapsed"]),
                         ("not_ready", "unsupported_host", None))
        for key in ("vm_touched", "source_authenticated", "launch_authorized", "stop_authorized",
                    "isolation_verified", "qualification_ready", "kernel_exit_witness"):
            self.assertIs(r[key], False)

    def test_transfer_uses_owned_handles_and_exact_access(self):
        ch, k = channel(), api()
        k.DuplicateHandle.return_value = 999
        with patch.object(w, "_api", k):
            w._transfer(SimpleNamespace(sentinel=432), SimpleNamespace(sentinel=543), ch)
        k.DuplicateHandle.assert_called_once_with(-1, 432, 543, 0x00100000, False, 0)
        self.assertEqual(ch.handle.value, 999)
        ch.delivery.release.assert_called_once_with()
        k.CloseHandle.assert_not_called()
        k.OpenProcess.assert_not_called()

    def test_failed_delivery_does_not_close_foreign_numeric_handle(self):
        ch, k = channel(), api()
        k.DuplicateHandle.return_value = 999
        ch.delivery.release.side_effect = OSError("private-marker")
        with patch.object(w, "_api", k), self.assertRaises(OSError):
            w._transfer(MagicMock(), MagicMock(), ch)
        k.CloseHandle.assert_not_called()
        ch, k = channel(), api()
        k.DuplicateHandle.return_value = 0
        with patch.object(w, "_api", k), self.assertRaises(w._Failure):
            w._transfer(MagicMock(), MagicMock(), ch)
        ch.delivery.release.assert_not_called()

    def test_no_delivered_handle_means_no_wait_or_close(self):
        for missing in (True, False):
            ch, k = channel(), api()
            ch.delivery.acquire.return_value = not missing
            ch.handle.value = 1024 if missing else 0
            with self.subTest(missing=missing), patch.object(w, "_api", k), self.assertRaises(w._Failure):
                w._guardian_body(ch)
            k.WaitForSingleObject.assert_not_called()
            k.CloseHandle.assert_not_called()

    def test_guardian_requires_exact_wait_results(self):
        for seq in ((0,), (1,), (0xffffffff,), (258, 258), (258, 128), (258, 0xffffffff)):
            ch, k = channel(), api()
            k.WaitForSingleObject.side_effect = seq
            with self.subTest(seq=seq), patch.object(w, "_api", k), self.assertRaises(w._Failure):
                w._guardian_body(ch)
            k.CloseHandle.assert_called_once_with(1024)
            ch.noticed.release.assert_not_called()
            ch.reply.release.assert_not_called()

    def test_observed_exit_is_insufficient_if_challenge_was_preloaded(self):
        for mode in ("semaphore", "token", "timestamp"):
            ch, k = channel(), api()
            ch.challenge.acquire.return_value = mode == "semaphore"
            ch.stamp.value = int(mode == "timestamp")
            ch.issued[0] = int(mode == "token")
            k.WaitForSingleObject.side_effect = (258, 0)
            with self.subTest(mode=mode), patch.object(w, "_api", k), self.assertRaises(w._Failure):
                w._guardian_body(ch)
            k.CloseHandle.assert_called_once_with(1024)
            ch.noticed.release.assert_not_called()

    def test_guardian_rejects_zero_token_or_stale_timestamp_and_closes(self):
        for mode in ("zero", "stale", "future"):
            ch, k = channel(), api()
            ch.challenge.acquire.side_effect = (False, True)
            k.WaitForSingleObject.side_effect = (258, 0)
            def issue(*args):
                ch.stamp.value = {"zero": 8, "stale": 1, "future": 9999}[mode]
                if mode != "zero":
                    ch.issued[0] = 1
            ch.noticed.release.side_effect = issue
            with self.subTest(mode=mode), patch.object(w, "_api", k), patch.object(
                w, "_now", side_effect=range(1, 100)
            ), self.assertRaises(w._Failure):
                w._guardian_body(ch)
            k.CloseHandle.assert_called_once_with(1024)
            ch.reply.release.assert_not_called()

    def test_guardian_reads_fixture_after_fresh_challenge_then_closes(self):
        ch, k = channel(), api()
        k.WaitForSingleObject.side_effect = (258, 0)
        ch.challenge.acquire.side_effect = (False, True)
        token = bytes(range(16))
        def issue():
            ch.stamp.value = w._now()
            ch.issued[:] = token
        ch.noticed.release.side_effect = issue
        with patch.object(w, "_api", k), patch.object(
            w, "_now", side_effect=range(1, 100)
        ), patch.object(w, "_fixed_off", wraps=w._fixed_off) as read:
            w._guardian_body(ch)
        self.assertEqual(read.call_count, 2)
        self.assertEqual(bytes(ch.echo), token)
        self.assertEqual(ch.trace[3], ch.stamp.value)
        self.assertGreaterEqual(ch.trace[4], ch.trace[3])
        ch.reply.release.assert_called_once()
        k.CloseHandle.assert_called_once_with(1024)

    def test_children_fail_redacted_and_cleanup_handles(self):
        ch, k = channel(), api()
        k.WaitForSingleObject.side_effect = OSError("private-marker")
        with patch.object(w, "_api", k), self.assertRaises(SystemExit) as err:
            w._guardian(ch)
        self.assertEqual(err.exception.code, 3)
        k.CloseHandle.assert_called_once_with(1024)
        ready, request = MagicMock(), MagicMock()
        request.acquire.return_value = False
        with self.assertRaises(SystemExit) as err:
            w._primary(ready, request)
        self.assertEqual(err.exception.code, 3)
        request.acquire.assert_called_once_with(timeout=w.CHILD_S)

    def test_drive_issues_token_post_join_and_requires_exact_echo(self):
        for mode in ("good", "wrong_echo", "early_reply", "premature_notice", "primary_bad",
                     "guardian_bad", "zero_random", "bad_length", "dup_notice", "late_notice"):
            ch, primary, guardian = channel(), MagicMock(), MagicMock()
            ch.trace[:2] = (100, 101)
            primary.exitcode = int(mode == "primary_bad")
            guardian.exitcode = int(mode == "guardian_bad")
            notice_checks = iter((mode == "premature_notice", mode == "dup_notice", mode == "late_notice"))
            def notice(*arg, **kwargs):
                if arg:
                    return next(notice_checks)
                ch.trace[2] = w._now()
                return True
            ch.noticed.acquire.side_effect = notice
            ch.reply.acquire.side_effect = (mode == "early_reply", True, False)
            def fresh(n):
                primary.join.assert_called_once()
                return bytes(16) if mode == "zero_random" else b"x" * (15 if mode == "bad_length" else n)
            def respond():
                ch.trace[3:] = (ch.stamp.value, w._now(), w._now())
                ch.echo[:] = (b"y" * 16 if mode == "wrong_echo" else ch.issued)
            ch.challenge.release.side_effect = respond
            with self.subTest(mode=mode), patch.object(w, "_now", side_effect=range(102, 400)), patch.object(
                w.secrets, "token_bytes", side_effect=fresh
            ) as rng:
                if mode == "good":
                    observed = w._drive(ch, MagicMock(), primary, guardian, 99)
                    self.assertLess(observed["primary_reaped_ns"], observed["challenge_ns"])
                    rng.assert_called_once_with(16)
                else:
                    with self.assertRaises(w._Failure):
                        w._drive(ch, MagicMock(), primary, guardian, 99)
                    if mode in ("premature_notice", "primary_bad", "early_reply"):
                        rng.assert_not_called()

    def test_high_resolution_deadline_checks_before_and_after_acquire(self):
        self.assertIs(w._now, w.time.perf_counter_ns)
        for stamps, calls in (([50], 0), ([40, 50], 1)):
            gate = MagicMock()
            with patch.object(w, "_now", side_effect=stamps), self.assertRaises(w._Failure):
                w._acquire(gate, 50)
            self.assertEqual(gate.acquire.call_count, calls)

    def test_deadline_equality_invalid(self):
        tr = [100, 101, 103, 105, 106, 107]
        self.assertRaises(w._Failure, w._validate, tr, 102, 104, 105, 108, 100 + w.TRIAL_NS)
        self.assertEqual(w._validate(tr, 102, 104, 105, 108, 99 + w.TRIAL_NS)["guardian_reaped_ns"],
                         w.TRIAL_NS - 1)

    def test_cleanup_independent_even_on_interrupt_and_partial_start(self):
        for interrupted in (False, True):
            ctx, primary, guardian = MagicMock(), MagicMock(), MagicMock()
            ctx.Process.side_effect = (primary, guardian)
            guardian.start.side_effect = OSError("private-marker")
            calls = []
            def clean(proc, role, report):
                calls.append((proc, role))
                if interrupted and role == "primary":
                    raise KeyboardInterrupt()
                return True
            with self.subTest(interrupted=interrupted), patch.object(w, "_supported", return_value=True), patch.object(
                w.mp, "get_context", return_value=ctx
            ), patch.object(w, "_Channel", return_value=channel()), patch.object(w, "_dispose", side_effect=clean):
                if interrupted:
                    with self.assertRaises(KeyboardInterrupt):
                        w.run_trial()
                else:
                    result = w.run_trial()
                    self.assertEqual((result["reason"], result["elapsed"]), ("cleanup_unverified", None))
            self.assertEqual(calls, [(primary, "primary"), (guardian, "guardian")])

    def test_ambiguous_partial_primary_start_cannot_be_marked_clean(self):
        ctx, primary = MagicMock(), MagicMock()
        ctx.Process.return_value = primary
        primary.pid = None
        primary.start.side_effect = OSError("private-marker")
        with patch.object(w, "_supported", return_value=True), patch.object(
            w.mp, "get_context", return_value=ctx
        ), patch.object(w, "_Channel", return_value=channel()):
            result = w.run_trial()
        self.assertEqual(result["reason"], "cleanup_unverified")
        self.assertIs(result["primary_reaped"], False)
        self.assertEqual(result["result"], "not_ready")
        self.assertIsNone(result["elapsed"])
        self.assertEqual(ctx.Process.call_count, 1)
        primary.terminate.assert_not_called()

    def test_trial_cleanup_only_downgrades(self):
        for mode in ("success", "bad_cleanup", "drive_failure", "bad_exitcode", "unjoined"):
            def clean(proc, role, report):
                report[role + "_reaped"] = mode != "unjoined"
                report[role + "_exitcode"] = 1 if mode == "bad_exitcode" else 0
                return mode != "bad_cleanup"
            with self.subTest(mode=mode), patch.object(w, "_supported", return_value=True), patch.object(
                w.mp, "get_context", return_value=MagicMock()
            ), patch.object(w, "_Channel", return_value=channel()), patch.object(w, "_transfer"), patch.object(
                w, "_drive", side_effect=(w._Failure("deadline") if mode == "drive_failure" else lambda *args: {"x": 1})
            ), patch.object(w, "_dispose", side_effect=clean):
                result = w.run_trial()
            self.assertEqual(result["result"], "observed_for_review" if mode == "success" else "not_ready")
            self.assertEqual(result["kernel_exit_witness"], mode == "success")
            self.assertIs(result["vm_touched"], False)
            self.assertIs(result["qualification_ready"], False)
            if mode != "success":
                self.assertIsNone(result["elapsed"])
            if mode in ("bad_exitcode", "unjoined"):
                self.assertEqual(result["reason"], "exit_unverified")


if __name__ == "__main__":
    unittest.main()

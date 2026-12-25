"""Fixed Linux process rehearsal: contract tests, with no live child in this suite."""
import io
import json
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import Mock, patch

from purposeguard import lab_supervisor_surrogate as lab


FALSE_FLAGS = ("vm_touched", "launch_authorized", "stop_authorized",
               "qualification_ready")


class SupervisorTests(unittest.TestCase):
    def assert_inert(self, receipt):
        for field in FALSE_FLAGS:
            self.assertIs(receipt[field], False, field)

    def test_invalid_selector_cannot_start_children_or_echo_input(self):
        class LooksValid(str):
            pass

        for selector in ("", "RESERVE", "reserve ", LooksValid("reserve"),
                         "private-selector", False, 1, None, [], {}):
            with self.subTest(selector=repr(selector)), \
                    patch("multiprocessing.get_context") as context:
                receipt = lab.run_trial(selector)
                context.assert_not_called()
                self.assertEqual((receipt["trial"], receipt["result"], receipt["reason"]),
                                 ("invalid", "not_ready", "invalid_trial"))
                self.assert_inert(receipt)
                self.assertNotIn("private-selector", json.dumps(receipt))
                self.assertIs(receipt["target_stop_sent"], False)
                self.assertIsNone(receipt["target_exitcode"])
                self.assertIsNone(receipt["producer_exitcode"])

    def test_non_linux_has_no_process_side_effect(self):
        with patch.object(sys, "platform", "win32"), patch("multiprocessing.get_context") as ctx:
            for trial in ("producer_exit", "reserve"):
                receipt = lab.run_trial(trial)
                self.assertEqual((receipt["result"], receipt["reason"]),
                                 ("not_ready", "unsupported_host"))
                self.assert_inert(receipt)
                self.assertIsNone(receipt["trigger_elapsed_ms"])
            ctx.assert_not_called()

    def test_invalid_cli_is_redacted_without_reading_stdin_or_running_trials(self):
        for arguments in (["private-selector"], ["--help"], ["reserve"],
                          ["--", "private-selector"], [""]):
            with self.subTest(arguments=arguments), \
                    patch.object(sys, "argv", ["surrogate", *arguments]), \
                    patch.object(sys, "stdin", Mock(spec_set=[])), \
                    patch.object(lab, "run_trial") as run, \
                    redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
                self.assertEqual(lab.main(), 2)
                run.assert_not_called()
                self.assertEqual(out.getvalue(), "")
                self.assertTrue(err.getvalue().strip())
                self.assertNotIn("private-selector", err.getvalue())

    def test_cli_stops_on_first_failure_and_preserves_order(self):
        for first_ok, second_ok in ((True, True), (False, True), (True, False), (False, False)):
            receipts = [{"trial": trial, "result": "observed_for_review" if ok else "not_ready"}
                        for trial, ok in zip(("producer_exit", "reserve"), (first_ok, second_ok))]
            with self.subTest(first_ok=first_ok, second_ok=second_ok), \
                    patch.object(sys, "argv", ["surrogate"]), \
                    patch.object(sys, "stdin", Mock(spec_set=[])), \
                    patch.object(lab, "run_trial", side_effect=receipts) as run, \
                    redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
                self.assertEqual(lab.main(), 0 if first_ok and second_ok else 1)
                expected = receipts if first_ok else receipts[:1]
                self.assertEqual([c.args for c in run.call_args_list],
                                 [(r["trial"],) for r in expected])
                parsed = json.loads(out.getvalue())
                self.assertEqual(parsed["scope"], "ordinary_linux_owned_processes_only")
                self.assertEqual(parsed["trials"], expected)
                self.assertEqual(err.getvalue(), "")


class FakeHost:
    """Model only the two owned handles; no PID lookup, real time or processes."""

    def __init__(self, fault=None):
        self.now = 1_000_000_000
        self.fault = fault
        self.children = []
        self.request_at = None

    def advance(self, seconds):
        assert seconds is not None and 0 <= seconds <= 12
        ns = int(seconds * 1_000_000_000)
        if ns and self.fault in ("last_valid_tick", "first_invalid_tick"):
            ns = max(ns, 999_999_999 if self.fault == "last_valid_tick" else 1_000_000_000)
        self.now += -1 if self.fault == "clock_regressed" and ns else ns

    def Semaphore(self, value):
        host = self

        class Slot:
            def __init__(self):
                self.count = value

            def release(self):
                self.count += 1

            def acquire(self, block=True, timeout=None):
                if self.count:
                    self.count -= 1
                    return True
                if block:
                    host.advance(timeout)
                return False

        return Slot()

    def Process(self, *, target, args, daemon):
        host = self
        index = len(host.children)

        class Child:
            def __init__(self):
                self.pid = None
                self.code = None
                self.closed = False
                self.terminations = 0
                self.kills = 0
                self.joins = []

            def start(self):
                self.pid = 101 + index  # never used as a selector
                if index == 1 and host.fault == "partial_start":
                    raise OSError("private-start-detail")
                if not (host.fault == "absent_ready" and index == 0):
                    args[0].release()

            @property
            def exitcode(self):
                if self.pid is not None and self.code is None:
                    if index == 1 and len(args) > 1 and args[1].count:
                        if host.request_at is None:
                            host.request_at = host.now
                        if host.fault != "never_exit":
                            self.code = 7 if host.fault == "bad_exit" else 0
                    if index == 1 and host.fault == "early_reserve_exit" and host.now > 1_100_000_000:
                        self.code = 0
                    if index == 0 and host.fault == "early_target":
                        self.code = 0
                return self.code

            def is_alive(self):
                return self.pid is not None and self.exitcode is None

            def terminate(self):
                assert self.pid is not None
                self.terminations += 1
                if index == 0 and host.fault == "stop_returns_late":
                    host.advance(3.0)
                if not (index == 0 and host.fault == "no_term"):
                    self.code = 0 if index == 0 and host.fault == "wrong_status" else -15

            def kill(self):
                assert self.pid is not None
                self.kills += 1
                self.code = -9

            def join(self, timeout=None):
                assert timeout is not None
                self.joins.append(timeout)
                if self.is_alive():
                    host.advance(timeout)

            def close(self):
                assert not self.is_alive()
                if index == 0 and host.fault == "close_error":
                    raise OSError("private handle error")
                self.closed = True

        handle = Child()
        self.children.append(handle)
        return handle

    def trial(self, kind):
        with patch.object(lab, "_linux_nonroot", return_value=True), \
                patch.object(lab.mp, "get_context", return_value=self) as ctx, \
                patch.object(lab.time, "monotonic_ns", side_effect=lambda: self.now), \
                patch.object(lab.time, "sleep", side_effect=self.advance):
            receipt = lab.run_trial(kind)
        ctx.assert_called_once_with("spawn")
        return receipt


class SupervisorFaultTests(unittest.TestCase):
    def test_fixed_paths_preserve_role_specific_trigger_evidence(self):
        for trial in ("producer_exit", "reserve"):
            with self.subTest(trial=trial):
                host = FakeHost()
                r = host.trial(trial)
                self.assertEqual((r["result"], r["reason"]), ("observed_for_review", trial))
                self.assertIs(r["producer_alive_at_trigger"], trial == "reserve")
                self.assertIs(r["target_alive_at_trigger"], True)
                self.assertEqual((r["target_exitcode"], r["producer_exitcode"]), (-15, 0))
                self.assertEqual((r["target_stop_sent"], r["target_reaped"], r["producer_reaped"]),
                                 (True, True, True))
                self.assertEqual(r["trigger_elapsed_ms"], 500 if trial == "reserve" else 0)
                self.assertLessEqual(r["trigger_elapsed_ms"], r["stop_elapsed_ms"])
                self.assertLessEqual(r["stop_elapsed_ms"], r["reap_elapsed_ms"])
                self.assertLess(r["reap_elapsed_ms"], 3000)
                self.assertTrue(all(not r[key] for key in FALSE_FLAGS))
                self.assertEqual([c.terminations for c in host.children], [1, 0])
                self.assertTrue(all(c.closed and c.joins and c.kills == 0 for c in host.children))

    def test_real_observation_window_does_not_backdate_late_tick(self):
        for fault, outcome, elapsed in (("last_valid_tick", "observed_for_review", 999),
                                       ("first_invalid_tick", "not_ready", None)):
            with self.subTest(fault=fault):
                r = FakeHost(fault).trial("reserve")
                self.assertEqual(r["result"], outcome)
                self.assertEqual(r["trigger_elapsed_ms"], elapsed)
                if elapsed is None:
                    self.assertFalse(r["target_stop_sent"])

    def test_no_success_without_ready_both_alive_or_clean_exit(self):
        for fault in ("absent_ready", "early_target", "bad_exit", "never_exit", "partial_start"):
            with self.subTest(fault=fault):
                host = FakeHost(fault)
                r = host.trial("producer_exit")
                self.assertEqual(r["result"], "not_ready")
                self.assertFalse(r["target_stop_sent"])
                self.assertIsNone(r["trigger_elapsed_ms"])
                self.assertTrue(all(c.closed and not c.is_alive() for c in host.children))
                self.assertTrue(all(not r[key] for key in FALSE_FLAGS))
                self.assertNotIn("private-start-detail", json.dumps(r))

    def test_fallback_or_wrong_status_cannot_turn_cleanup_into_success(self):
        for fault in ("no_term", "wrong_status", "close_error", "stop_returns_late"):
            with self.subTest(fault=fault):
                host = FakeHost(fault)
                r = host.trial("producer_exit")
                self.assertEqual(r["result"], "not_ready")
                self.assertTrue(r["target_stop_sent"])
                self.assertTrue(all(not r[key] for key in FALSE_FLAGS))
                self.assertFalse(any(c.is_alive() for c in host.children))
                self.assertNotIn("private handle error", json.dumps(r))
                if fault == "no_term":
                    self.assertEqual(host.children[0].kills, 1)
                    self.assertEqual(r["target_exitcode"], -9)
                if fault == "stop_returns_late":
                    self.assertIsNone(r["reap_elapsed_ms"])
                if fault == "wrong_status":
                    self.assertEqual(r["target_exitcode"], 0)

    def test_privileged_linux_host_is_rejected_before_spawn(self):
        with patch.object(sys, "platform", "linux"), patch.object(lab.os, "geteuid",
                return_value=0, create=True), patch.object(lab.mp, "get_context") as ctx:
            r = lab.run_trial("reserve")
            self.assertEqual((r["result"], r["reason"]), ("not_ready", "unsupported_host"))
            ctx.assert_not_called()

    def test_unexpected_context_failure_is_redacted(self):
        with patch.object(lab, "_linux_nonroot", return_value=True), \
                patch.object(lab.mp, "get_context", side_effect=OSError("private context")):
            r = lab.run_trial("reserve")
        self.assertEqual((r["result"], r["reason"]), ("not_ready", "host_error"))
        self.assertNotIn("private context", json.dumps(r))
        self.assertFalse(r["target_reaped"] or r["producer_reaped"])

    def test_clock_regression_and_early_reserve_exit_do_not_authorize_stop(self):
        for fault, reason in (("clock_regressed", "clock_regressed"),
                              ("early_reserve_exit", "premature_exit")):
            with self.subTest(fault=fault):
                host = FakeHost(fault)
                r = host.trial("reserve")
                self.assertEqual((r["result"], r["reason"]), ("not_ready", reason))
                self.assertFalse(r["target_stop_sent"])
                self.assertIsNone(r["trigger_elapsed_ms"])
                self.assertTrue(all(c.closed and not c.is_alive() for c in host.children))

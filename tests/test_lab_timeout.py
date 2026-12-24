"""Inert timeout control tests: no real child, wait, signal, sleep, or limit change."""
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, call, patch

from purposeguard import lab_timeout as lab


class ChildTests(unittest.TestCase):
    def simulate(self, changes=None, short_write=False, wrong_readback=False):
        proc, resources, clock = Mock(), Mock(), Mock()
        proc.geteuid.return_value = 42
        proc.fstat.return_value.st_mode = stat.S_IFREG | 0o600
        effective = {}
        for name, _ in lab.LIMITS.values():
            setattr(resources, name, name)
            effective[name] = (-1, -1)
        effective.update(changes or {})
        resources.RLIM_INFINITY = -1
        resources.getrlimit.side_effect = effective.__getitem__
        if not wrong_readback:
            resources.setrlimit.side_effect = effective.__setitem__
        actions = []
        proc.write.side_effect = lambda fd, marker: (
            actions.append((fd, marker)) or (1 if short_write else len(marker)))
        clock.sleep.side_effect = lambda seconds: actions.append(("sleep", seconds))
        definitions = {}
        with patch.dict(sys.modules, {"os": proc, "resource": resources, "time": clock}):
            exec(lab._CHILD_DEFS, definitions)  # defines only the self-authored fixed function
        return proc, resources, actions, definitions["fixed_child"]

    def test_limits_read_back_and_marker_sleep_order(self):
        _, caps, actions, child = self.simulate()
        self.assertEqual(child(), 0)
        self.assertEqual(actions, [(1, b"READY\n"), ("sleep", 3), (1, b"COMPLETE\n")])
        names = [("RLIMIT_CPU", 2), ("RLIMIT_AS", 134217728),
                 ("RLIMIT_FSIZE", 4096), ("RLIMIT_NOFILE", 32)]
        self.assertEqual(caps.method_calls, [call.getrlimit(n) for n, v in names]
                         + [c for n, v in names for c in (call.setrlimit(n, (v, v)), call.getrlimit(n))])

    def test_lower_inherited_limits_do_not_raise_or_emit(self):
        for name, cap in lab.LIMITS.values():
            for bounds in ((cap - 1, cap), (cap - 1, cap - 1)):
                with self.subTest(name=name, bounds=bounds):
                    _, caps, actions, child = self.simulate({name: bounds})
                    self.assertEqual(child(), 2)
                    caps.setrlimit.assert_not_called()
                    self.assertEqual(actions, [])

    def test_root_nonregular_capture_readback_and_short_write_fail_before_sleep(self):
        for mode in ("root", "pipe", "readback", "short_write"):
            proc, _, actions, child = self.simulate(short_write=mode == "short_write", wrong_readback=mode == "readback")
            if mode == "root":
                proc.geteuid.return_value = 0
            elif mode == "pipe":
                proc.fstat.return_value.st_mode = stat.S_IFIFO
            with self.subTest(mode=mode):
                self.assertEqual(child(), 2)
                self.assertEqual(actions, [(1, b"READY\n")] if mode == "short_write" else [])


def timeout():
    return subprocess.TimeoutExpired("fixed child", 1)


def stub(waits=None, poll=None, status=-9):
    child = Mock()
    child.wait.side_effect = waits if waits is not None else [timeout(), status]
    child.returncode = status
    child.poll.return_value = poll
    return child


class DeadlineTests(unittest.TestCase):
    def setUp(self):
        # Isolate wait/reap semantics here; readiness is separately exercised below.
        ready = patch.object(lab, "_await_ready", return_value=True)
        ready.start()
        self.addCleanup(ready.stop)

    def test_expected_timeout_signals_only_known_child_and_confirms_exact_wait(self):
        child = stub()
        with patch.object(lab.signal, "SIGKILL", 9, create=True):
            self.assertEqual(lab._hit_deadline(child, None, None), lab.SUCCESS)
        self.assertEqual(child.method_calls, [call.wait(timeout=1), call.poll(), call.kill(), call.wait(timeout=2)])

    def test_exited_child_never_killed_and_timeout_race_is_not_success(self):
        early = stub([0])
        self.assertEqual(lab._hit_deadline(early, None, None), "completed_before_deadline")
        self.assertEqual(early.method_calls, [call.wait(timeout=1)])
        raced = stub([timeout()], poll=0)
        self.assertEqual(lab._hit_deadline(raced, None, None), "termination_unconfirmed")
        self.assertEqual(raced.method_calls, [call.wait(timeout=1), call.poll()])

    def test_reap_timeout_wrong_or_unconfirmed_status_and_signal_errors_fail(self):
        for mode in ("timeout", "wrong", "inconsistent", "kill_error", "poll_error"):
            child = stub([timeout(), {"timeout": timeout(), "wrong": 0}.get(mode, -9)])
            if mode == "inconsistent":
                child.returncode = None
            elif mode == "kill_error":
                child.kill.side_effect = OSError("unavailable")
            elif mode == "poll_error":
                child.poll.side_effect = OSError("unavailable")
            with self.subTest(mode=mode), patch.object(lab.signal, "SIGKILL", 9, create=True):
                self.assertEqual(lab._hit_deadline(child, None, None), "termination_unconfirmed")
                self.assertEqual(child.wait.call_args_list, [call(timeout=1), call(timeout=2)])
                self.assertLessEqual(child.kill.call_count, 1)

    def test_unexpected_initial_wait_failure_also_attempts_bounded_cleanup(self):
        child = stub([OSError("wait unavailable"), -9])
        with patch.object(lab.signal, "SIGKILL", 9, create=True), self.assertRaises(OSError):
            lab._hit_deadline(child, None, None)
        self.assertEqual(child.method_calls, [call.wait(timeout=1), call.poll(), call.kill(), call.wait(timeout=2)])


class ReadinessTests(unittest.TestCase):
    def test_ready_observed_before_wait_and_delayed_ready_after_wait_is_impossible(self):
        for mode in ("immediate", "delayed_before_wait", "late_on_cleanup"):
            events = []
            child = stub()
            data = lab.READY if mode == "immediate" else b""

            def read(*_):
                events.append(("read", data))
                return data

            def poll():
                nonlocal data
                events.append(("poll", None))
                if mode == "late_on_cleanup" and child.poll.call_count > lab.READY_MAX_CHECKS:
                    data = lab.READY
                return None

            def pause(_):
                nonlocal data
                if mode == "delayed_before_wait":
                    data = lab.READY

            def wait(*, timeout):
                events.append(("wait", timeout))
                if timeout == lab.DEADLINE_SECONDS:
                    raise subprocess.TimeoutExpired("fixed", timeout)
                return -9

            child.poll.side_effect = poll
            child.wait.side_effect = wait
            with self.subTest(mode=mode), patch.object(lab, "_capture_bytes", side_effect=read), patch.object(
                lab.time, "monotonic", return_value=0
            ), patch.object(lab.time, "sleep", side_effect=pause) as sleep, patch.object(
                lab.signal, "SIGKILL", 9, create=True
            ):
                got = lab._hit_deadline(child, None, None)
            if mode == "late_on_cleanup":
                self.assertEqual(got, "invalid_capture")
                self.assertNotIn(("wait", 1), events)
                self.assertEqual(sleep.call_count, lab.READY_MAX_CHECKS - 1)
                self.assertEqual(data, lab.READY)  # READY during cleanup cannot promote result
            else:
                self.assertEqual(got, lab.SUCCESS)
                self.assertLess(events.index(("read", lab.READY)), events.index(("wait", 1)))

    def test_readiness_deadline_expired_or_child_exited_never_starts_wait(self):
        for mode in ("deadline", "exited"):
            child = stub([-9], poll=0 if mode == "exited" else None)
            with self.subTest(mode=mode), patch.object(lab, "_capture_bytes", return_value=lab.READY), patch.object(
                lab.time, "monotonic", side_effect=[0, 0.1, 1.1]
            ), patch.object(lab.time, "sleep", side_effect=AssertionError("unexpected sleep")), patch.object(
                lab.signal, "SIGKILL", 9, create=True
            ):
                self.assertEqual(lab._hit_deadline(child, None, None), "invalid_capture")
            self.assertNotIn(call(timeout=1), child.wait.call_args_list)
            if mode == "exited":
                child.kill.assert_not_called()



class ProducerTests(unittest.TestCase):
    def test_no_child_on_preconditions_or_cli_arguments(self):
        with patch.object(lab, "_child_trial", side_effect=AssertionError("unexpected trial")):
            with patch.object(lab.sys, "platform", "win32"):
                self.assertEqual(lab.probe()["reason"], "unsupported_platform")
            with patch.object(lab.sys, "platform", "linux"), patch.object(lab.sys, "implementation", Mock(name="other")):
                self.assertEqual(lab.probe()["reason"], "unsupported_platform")
            with patch.object(lab.sys, "platform", "linux"), patch.object(lab.os, "geteuid", return_value=0, create=True):
                self.assertEqual(lab.probe()["reason"], "nonroot_required")
            with patch.object(sys, "stdout", new_callable=io.StringIO) as output:
                self.assertEqual(lab.main(["--program"]), 2)
            envelope = json.loads(output.getvalue())
            self.assertEqual(envelope["receipt"]["reason"], "unsupported_arguments")
            self.assertEqual(envelope["receipt_sha256"], hashlib.sha256(lab._canonical(envelope["receipt"])).hexdigest())

    def test_positive_requires_confirmed_cleanup_and_failed_trials_never_authorize(self):
        for outcome in (lab.SUCCESS, "termination_unconfirmed", "invalid_capture", "local_trial_failed"):
            for cleanup in ("scratch_path_absent", "scratch_path_remains", "unavailable"):
                child = dict(lab._result(outcome), cleanup=cleanup)
                with self.subTest(outcome=outcome, cleanup=cleanup), patch.object(lab.sys, "platform", "linux"), patch.object(
                    lab.os, "geteuid", return_value=42, create=True
                ), patch.object(lab, "_child_trial", return_value=child):
                    receipt = lab.probe()
                positive = outcome == lab.SUCCESS and cleanup == "scratch_path_absent"
                self.assertEqual(receipt["reason"], "expected_timeout_observed" if positive else "local_checks_incomplete")
                for flag in ("source_authenticated", "guest_isolation_verified", "launch_authorized"):
                    self.assertIs(receipt[flag], False)

    def test_private_regular_file_only_exact_ready_with_mock_child(self):
        # Real Linux filesystem metadata is part of this parent path. Other OSes
        # must refuse at the public boundary rather than emulate Unix semantics.
        if sys.platform != "linux":
            self.assertEqual(lab.probe()["reason"], "unsupported_platform")
            return
        for mode in ("exact", "empty", "short", "two", "extra", "complete", "large", "replacement", "extra_file", "wrong_mode", "complete_after_ready"):
            def fake_launch(command, **options):
                self.assertEqual(command, [sys.executable, "-I", "-S", "-B", "-c", lab.CHILD])
                self.assertEqual(options.keys(), {"env", "close_fds", "cwd", "stdout", "stdin", "stderr"})
                self.assertEqual((options["env"], options["close_fds"]), ({}, True))
                self.assertEqual((options["stdin"], options["stderr"]), (subprocess.DEVNULL, subprocess.DEVNULL))
                self.assertEqual(stat.S_IMODE(options["cwd"].stat().st_mode), 0o700)
                capture = options["stdout"]
                self.assertTrue(stat.S_ISREG(os.fstat(capture.fileno()).st_mode))
                raw = {"empty": b"", "short": b"READY", "two": lab.READY * 2, "extra": lab.READY + b"x",
                       "complete": lab.READY + lab.COMPLETE, "large": lab.READY + b"x" * 1024}.get(mode, lab.READY)
                capture.write(raw)
                path = options["cwd"] / "markers.bin"
                if mode == "replacement":
                    path.unlink()
                    path.write_bytes(lab.READY)
                elif mode == "extra_file":
                    (options["cwd"] / "extra").touch()
                elif mode == "wrong_mode":
                    path.chmod(0o644)
                child = stub()
                if mode == "complete_after_ready":
                    def wait(*, timeout):
                        if timeout == lab.DEADLINE_SECONDS:
                            self.assertEqual(capture.tell(), len(lab.READY))  # pread did not move it
                            capture.write(lab.COMPLETE)
                            raise subprocess.TimeoutExpired(command, timeout)
                        return -9
                    child.wait.side_effect = wait
                return child
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as tmp, patch.object(
                lab, "SCRATCH_ROOT", Path(tmp)
            ), patch.object(lab.subprocess, "Popen", side_effect=fake_launch), patch.object(
                lab.time, "monotonic", return_value=0
            ), patch.object(lab.time, "sleep"):
                got = lab._child_trial()
                self.assertEqual(got["outcome"], lab.SUCCESS if mode == "exact" else "invalid_capture")
                self.assertEqual(got["cleanup"], "scratch_path_absent")
                if mode != "exact":
                    self.assertIsNone(got["effective_rlimits"])
                self.assertEqual(list(Path(tmp).iterdir()), [])


if __name__ == "__main__":
    unittest.main()

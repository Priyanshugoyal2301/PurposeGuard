"""Mock-only tests for the Windows showvminfo adapter; no controller is run."""
import os
import subprocess
import unittest
from unittest.mock import Mock, patch

from purposeguard import lab_watchdog_query as q
from purposeguard.lab_watchdog import CloneIdentity


TARGET = CloneIdentity("PurposeGuard-Qualification-6001",
                       "01234567-1234-5678-8123-0123456789ab",
                       "11234567-1234-5678-8123-0123456789ab")
RAW = (f'name="{TARGET.name}"\nUUID="{TARGET.vm_uuid}"\nVMState="poweroff"\n'
       f'storagecontrollername0="SATA"\n"SATA-ImageUUID-0-0"="{TARGET.disk_uuid}"\n').encode()


class Pipe:
    def __init__(self, data=b"", eof=True):
        self.data = data
        self.eof = eof
        self.closed = False
        self.reads = []

    def available(self):
        return len(self.data) or (None if self.eof else 0)

    def read(self, n):
        self.reads.append(n)
        chunk, self.data = self.data[:n], self.data[n:]
        return chunk

    def close(self):
        self.closed = True


class QueryTests(unittest.TestCase):
    def setUp(self):
        self.proc = Mock(stdout=Pipe(RAW), stderr=Pipe())
        self.proc.poll.return_value = 0
        self.tick = 0
        self.spawn = self.enterContext(patch.object(q, "_spawn", return_value=self.proc))
        self.avail = self.enterContext(patch.object(q, "_available", side_effect=lambda p: p.available()))
        self.clock = self.enterContext(patch.object(q.time, "monotonic_ns", side_effect=lambda: self.tick))
        self.enterContext(patch.object(q.time, "sleep", side_effect=self.sleep))

    def sleep(self, seconds):
        self.tick += int(seconds * 1_000_000_000)

    def reason(self, expected, target=TARGET, *, query=q.query_poweroff):
        with self.assertRaises(q.QueryError) as caught:
            query(target)
        self.assertEqual(str(caught.exception), expected)

    def test_valid_requires_exact_identity_poweroff_and_both_eof(self):
        self.assertEqual(q.query_poweroff(TARGET), RAW)
        self.spawn.assert_called_once_with(TARGET.vm_uuid)
        self.assertTrue(self.proc.stdout.closed and self.proc.stderr.closed)
        self.proc.kill.assert_not_called()

    def test_unvalidated_or_damaged_target_never_spawns(self):
        for invalid in (None, "controller", object()):
            self.reason("invalid_target", invalid)
        damaged = CloneIdentity(TARGET.name, TARGET.vm_uuid, TARGET.disk_uuid)
        object.__setattr__(damaged, "vm_uuid", "bad input")
        self.reason("invalid_target", damaged)
        self.spawn.assert_not_called()

    def test_redacts_spawn_error(self):
        self.spawn.side_effect = OSError("private path")
        self.reason("controller_unavailable")

    def test_opens_with_restricted_argv_environment_and_no_shell(self):
        with patch.object(q, "_spawn", _ORIGINAL_SPAWN), patch.object(os, "name", "nt"), \
             patch.dict(os.environ, {"SystemRoot": "example", "PG_TEST_SECRET": "not-in-child"}, clear=True), \
             patch.object(subprocess, "CREATE_NO_WINDOW", 0x08000000, create=True), \
             patch.object(subprocess, "Popen", return_value=self.proc) as popen:
            self.assertEqual(q.query_poweroff(TARGET), RAW)
        args, kwargs = popen.call_args
        self.assertEqual(args[0], [q._CONTROLLER, "showvminfo", TARGET.vm_uuid, "--machinereadable"])
        self.assertEqual(kwargs["cwd"], q._DIRECTORY)
        self.assertEqual(kwargs["executable"], q._CONTROLLER)
        self.assertEqual(kwargs["env"], {"SystemRoot": "example"})
        self.assertIs(kwargs["shell"], False)
        self.assertIs(kwargs["close_fds"], True)
        self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)

    def test_non_windows_fails_without_spawn(self):
        with patch.object(q, "_spawn", _ORIGINAL_SPAWN), patch.object(os, "name", "posix"), \
             patch.object(subprocess, "Popen") as popen:
            self.reason("unsupported_platform")
            popen.assert_not_called()

    def test_wrong_identity_and_malformed_output_fail_closed(self):
        for raw in (b"", RAW + b"junk", RAW.replace(TARGET.vm_uuid.encode(), TARGET.disk_uuid.encode()),
                    RAW.replace(TARGET.name.encode(), b"other"), RAW.replace(b"VMState", b"vmstate")):
            self.proc.stdout = Pipe(raw)
            self.reason("invalid_observation")

    def test_non_poweroff_states_never_succeed(self):
        for state in (b"running", b"starting", b"stopping"):
            self.proc.stdout = Pipe(RAW.replace(b"poweroff", state))
            self.reason("not_powered_off")

    def test_general_observation_returns_exact_known_states_including_transitions(self):
        for state in (b"poweroff", b"starting", b"running", b"stopping"):
            with self.subTest(state=state):
                raw = RAW.replace(b"poweroff", state)
                self.proc.stdout, self.proc.stderr = Pipe(raw), Pipe()
                self.assertEqual(q.query_observation(TARGET), raw)
                self.spawn.assert_called_with(TARGET.vm_uuid)
                self.assertTrue(self.proc.stdout.closed and self.proc.stderr.closed)
        self.assertEqual(self.spawn.call_count, 4)

    def test_general_observation_refuses_unknown_ambiguous_and_wrong_disk_states(self):
        running = RAW.replace(b"poweroff", b"running")
        for raw in (running.replace(b"running", b"paused"), running.replace(b"running", b"RUNNING"),
                    running + b'VMState="stopping"\n',
                    running.replace(TARGET.disk_uuid.encode(), TARGET.vm_uuid.encode())):
            with self.subTest(raw=raw):
                self.proc.stdout, self.proc.stderr = Pipe(raw), Pipe()
                self.reason("invalid_observation", query=q.query_observation)
                self.assertTrue(self.proc.stdout.closed and self.proc.stderr.closed)

    def test_general_observation_keeps_preflight_and_capture_limits(self):
        self.reason("invalid_target", None, query=q.query_observation)
        self.spawn.assert_not_called()
        self.proc.stdout = Pipe(b"a" * (q._STDOUT_CAP + 1))
        self.reason("stdout_overflow", query=q.query_observation)
        self.assertEqual(self.proc.stdout.reads, [])
        self.proc.stdout, self.proc.stderr = Pipe(RAW, eof=False), Pipe()
        self.proc.poll.return_value = None
        self.reason("query_timeout", query=q.query_observation)
        self.proc.kill.assert_called_once_with()
        self.proc.wait.assert_called_once_with(timeout=q._REAP_SECONDS)
        self.assertTrue(self.proc.stdout.closed and self.proc.stderr.closed)

    def test_general_observation_redacts_diagnostics_and_requires_cleanup(self):
        self.proc.stderr = Pipe(b"fixture-only diagnostic")
        self.reason("controller_stderr", query=q.query_observation)
        self.assertEqual(self.proc.stderr.reads, [])
        self.proc.stdout, self.proc.stderr = Pipe(RAW), Pipe(b"fixture-only diagnostic")
        self.proc.poll.return_value = None
        self.proc.wait.side_effect = subprocess.TimeoutExpired("fixture-only command", 0.2)
        self.reason("cleanup_unverified", query=q.query_observation)
        self.assertTrue(self.proc.stdout.closed and self.proc.stderr.closed)

    def test_output_at_cap_and_one_byte_beyond(self):
        prefix = RAW + b'padding="'
        exact = prefix + b"p" * (65536 - len(prefix) - 2) + b'"\n'
        self.proc.stdout = Pipe(exact)
        self.assertEqual(q.query_poweroff(TARGET), exact)
        self.assertTrue(all(0 < n <= 4096 for n in self.proc.stdout.reads))
        self.proc.stdout = Pipe(exact + b"x")
        self.reason("stdout_overflow")
        self.assertEqual(self.proc.stdout.reads, [])

    def test_any_stderr_fails_without_copy(self):
        for n, code in ((1, "controller_stderr"), (1024, "controller_stderr"),
                        (1025, "stderr_overflow")):
            self.proc.stderr = Pipe(b"x" * n)
            self.reason(code)
            self.assertEqual(self.proc.stderr.reads, [])

    def test_nonzero_exit_is_failure(self):
        self.proc.poll.return_value = 1
        self.reason("controller_failed")

    def test_empty_but_still_open_pipe_times_out(self):
        self.proc.stdout.eof = False
        self.reason("query_timeout")
        self.assertTrue(self.proc.stdout.closed and self.proc.stderr.closed)

    def test_exact_deadline_after_spawn_rejects_and_reaps(self):
        def late(_vm_uuid):
            self.tick += q._BUDGET_NS
            return self.proc
        self.spawn.side_effect = late
        self.proc.poll.return_value = None
        self.reason("query_timeout")
        self.proc.kill.assert_called_once_with()
        self.proc.wait.assert_called_once_with(timeout=q._REAP_SECONDS)

    def test_expiry_during_parse_cannot_succeed(self):
        def late_parse(*_args):
            self.tick += q._BUDGET_NS
            return "poweroff"
        with patch.object(q, "parse_state", side_effect=late_parse):
            self.reason("query_timeout")

    def test_unverified_cleanup_overrides_original_error(self):
        self.proc.poll.return_value = None
        self.proc.stderr = Pipe(b"private text")
        self.proc.wait.side_effect = subprocess.TimeoutExpired("redact", 0.2)
        self.reason("cleanup_unverified")
        self.assertTrue(self.proc.stdout.closed and self.proc.stderr.closed)

    def test_exit_race_still_requires_bounded_reap(self):
        self.proc.poll.return_value = None
        self.proc.stderr = Pipe(b"private text")
        self.proc.kill.side_effect = OSError("already exited")
        self.reason("controller_stderr")
        self.proc.wait.assert_called_once_with(timeout=q._REAP_SECONDS)

    def test_read_and_pipe_failure_are_redacted_and_closed(self):
        self.avail.side_effect = OSError("private text")
        self.reason("controller_unavailable")
        self.assertTrue(self.proc.stdout.closed and self.proc.stderr.closed)


_ORIGINAL_SPAWN = q._spawn

if __name__ == "__main__":
    unittest.main()

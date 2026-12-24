"""Powered-off guardian tests: fixed self-authored workers, never a VM query."""
import io
import json
import unittest
from contextlib import redirect_stdout
from unittest.mock import Mock, patch

from purposeguard import lab_watchdog_rehearsal as lab
from purposeguard.lab_watchdog import CloneIdentity

VM = "11111111-1111-4111-8111-111111111111"
DISK = "22222222-2222-4222-8222-222222222222"
EPOCH = "33333333-3333-4333-8333-333333333333"
TARGET = CloneIdentity("PurposeGuard-Qualification-1234", VM, DISK)
BIND = {"name": TARGET.name, "vm_uuid": VM, "disk_uuid": DISK, "epoch": EPOCH}


def sample(target, state="poweroff"):
    return (f'name="{target.name}"\nUUID="{target.vm_uuid}"\nVMState="{state}"\n'
            f'storagecontrollername0="SATA"\n"SATA-ImageUUID-0-0"="{target.disk_uuid}"\n'
            'unrelated="sensitive-test-sentinel"\n').encode()


def harmless_worker(channel, target):
    # The process starts with fresh imports. Its sole query is replaced IN
    # the child; independence of cross-process handles and clocks is real.
    with patch.object(lab, "query_poweroff", return_value=sample(target)) as query:
        lab._producer(channel, target)
        if query.call_count != 2:
            raise SystemExit(3)


def incomplete_worker(channel, target):
    channel.publish(0)
    if channel.request.acquire(timeout=3):
        channel.buf[:3] = b"abc"  # Unpublished, partial bytes cannot be evidence.
    # Deliberate *unexpected* clean exit; no observations accepted.


def wrong_state_worker(channel, target):
    with patch.object(lab, "query_poweroff", return_value=sample(target, "running")):
        lab._producer(channel, target)


def no_fault_ack_worker(channel, target):
    channel.publish(0)
    for seq in (1, 2):
        if not channel.request.acquire(timeout=3):
            return
        channel.publish(seq, sample(target))
    channel.request.acquire(timeout=3)
    # Exit with zero, but without acknowledging the requested transition.


class RehearsalTests(unittest.TestCase):
    def run_fixed(self, worker, final_state="poweroff"):
        with patch.object(lab, "_windows_host", return_value=True), \
                patch.object(lab, "_producer", worker), \
                patch.object(lab, "query_poweroff", return_value=sample(TARGET, final_state)) as final:
            report = lab.run_rehearsal(TARGET, EPOCH)
        for private in (TARGET.name, VM, DISK, EPOCH, "sensitive-test-sentinel"):
            self.assertNotIn(private, json.dumps(report))
        self.assertIs(report["launch_authorized"], False)
        self.assertEqual(report["watchdog"], "not_ready")
        return report, final.call_count

    def test_real_spawn_semantic_handshake_and_terminal_exit(self):
        report, queries = self.run_fixed(harmless_worker)
        self.assertEqual((report["result"], report["reason"], queries),
                         ("observed_for_review", "expected_producer_exit", 1))
        self.assertTrue(report["expected_exit_observed"])
        self.assertTrue(report["producer_cleanly_reaped"])
        self.assertTrue(report["final_poweroff_observed"])
        self.assertEqual(len(report["sample_ms"]), 2)
        self.assertTrue(all(0 <= t <= 2000 for t in report["sample_ms"]))
        self.assertLessEqual(report["exit_request_to_detection_ms"], 5250)

    def test_unpublished_partial_observation_and_early_exit(self):
        report, queries = self.run_fixed(incomplete_worker)
        self.assertEqual(report["result"], "not_ready")
        self.assertEqual(report["sample_ms"], [])
        self.assertFalse(report["expected_exit_observed"])
        self.assertEqual(queries, 0)

    def test_running_state_never_reaches_fault_phase(self):
        report, queries = self.run_fixed(wrong_state_worker)
        self.assertEqual(report["reason"], "sample_rejected")
        self.assertFalse(report["expected_exit_observed"])
        self.assertEqual(queries, 0)

    def test_exit_code_zero_is_not_fault_ack(self):
        report, queries = self.run_fixed(no_fault_ack_worker)
        self.assertEqual(len(report["sample_ms"]), 2)
        self.assertEqual(report["result"], "not_ready")
        self.assertFalse(report["expected_exit_observed"])
        self.assertEqual(queries, 0)

    def test_independent_final_probe_does_not_clear_latch(self):
        report, queries = self.run_fixed(harmless_worker, "running")
        self.assertTrue(report["expected_exit_observed"])
        self.assertEqual((report["reason"], queries), ("final_state_unverified", 1))
        self.assertFalse(report["final_poweroff_observed"])

    def test_non_windows_or_invalid_binding_never_spawns(self):
        tampered = CloneIdentity(TARGET.name, VM, DISK)
        object.__setattr__(tampered, "name", "not-a-clone")
        with patch.object(lab.multiprocessing, "get_context") as ctx, \
                patch.object(lab, "_windows_host", return_value=False):
            for target, epoch, expected in ((TARGET, EPOCH, "unsupported_host"),
                                           (TARGET, VM, "invalid_binding"),
                                           (tampered, EPOCH, "invalid_binding"),
                                           (object.__new__(CloneIdentity), EPOCH, "invalid_binding"),
                                           (None, EPOCH, "invalid_binding")):
                self.assertEqual(lab.run_rehearsal(target, epoch)["reason"], expected)
            ctx.assert_not_called()

    def test_binding_requires_one_closed_exact_small_record(self):
        self.assertEqual(lab._binding(json.dumps(BIND).encode()), (TARGET, EPOCH))
        duplicate = json.dumps(BIND).replace('"epoch":', '"name":"duplicate","epoch":')
        for invalid in (b"", b"\xff", b"x" * 1025, duplicate.encode(), b"[]",
                        json.dumps(dict(BIND, unexpected=False)).encode(),
                        json.dumps(dict(BIND, epoch=12)).encode(),
                        json.dumps(dict(BIND, epoch=DISK)).encode()):
            with self.subTest(invalid=invalid[:10]), self.assertRaises(ValueError):
                lab._binding(invalid)

    def test_cli_never_accepts_a_command_or_prints_binding(self):
        with patch.object(lab.sys, "argv", ["rehearsal", "--run-a-command"]), \
                patch.object(lab, "run_rehearsal") as run, \
                redirect_stdout(io.StringIO()) as out:
            self.assertEqual(lab.main(), 2)
        self.assertEqual(json.loads(out.getvalue()),
                         {"result":"not_ready", "reason":"invalid_input", "launch_authorized":False})
        run.assert_not_called()

    def test_cli_accepts_only_closed_stdin_and_returns_nonzero_for_not_ready(self):
        with io.TextIOWrapper(io.BytesIO(json.dumps(BIND).encode())) as stream, \
                patch.object(lab.sys, "stdin", stream), patch.object(lab.sys, "argv", ["rehearsal"]), \
                patch.object(lab, "run_rehearsal", return_value=lab._report()) as run, \
                redirect_stdout(io.StringIO()) as out:
            self.assertEqual(lab.main(), 1)
        run.assert_called_once_with(TARGET, EPOCH)
        self.assertNotIn(VM, out.getvalue())

    def test_unsolicited_or_oversized_publication_rejected(self):
        ctx = lab.multiprocessing.get_context("spawn")
        channel = lab._Channel(ctx)
        with self.assertRaises(ValueError):
            channel.publish(1, b"x" * (lab.LIMIT + 1))
        channel.publish(0)
        proc = Mock(exitcode=None)
        with self.assertRaisesRegex(lab._Failure, "unsolicited_response"):
            lab._request(channel, proc)
        self.assertFalse(channel.request.acquire(False))

    def test_forced_cleanup_is_only_exact_owned_child_and_never_verifies(self):
        ctx = lab.multiprocessing.get_context("spawn")
        channel = lab._Channel(ctx)
        proc = Mock(exitcode=None)
        self.assertFalse(lab._cleanup(channel, proc))
        proc.terminate.assert_called_once_with()
        self.assertEqual([c.args for c in proc.join.call_args_list], [(3.0,), (0.5,)])
        self.assertEqual(channel.cancel.value, 1)

    def test_wake_join_and_terminate_errors_still_attempt_bounded_exact_cleanup(self):
        channel, proc = Mock(), Mock(exitcode=None)
        channel.request.release.side_effect = OSError("private channel details")
        proc.join.side_effect = OSError("private process details")
        proc.terminate.side_effect = OSError("private details")
        with patch.object(lab.time, "sleep") as pause:
            self.assertFalse(lab._cleanup(channel, proc))
        pause.assert_called_once()
        proc.terminate.assert_called_once_with()
        self.assertEqual([c.args for c in proc.join.call_args_list], [(3.0,), (0.5,)])

    def test_partial_startup_uses_only_known_handle_and_never_reports_clean(self):
        for pid in (None, 123):
            with self.subTest(has_handle=pid is not None):
                ctx, channel, proc = Mock(), Mock(), Mock(pid=pid, exitcode=0)
                ctx.Process.return_value = proc
                proc.start.side_effect = OSError("private startup detail")
                with patch.object(lab, "_windows_host", return_value=True), \
                        patch.object(lab.multiprocessing, "get_context", return_value=ctx), \
                        patch.object(lab, "_Channel", return_value=channel), \
                        patch.object(lab, "_cleanup", return_value=False) as tidy, \
                        patch.object(lab, "_drive") as drive:
                    report = lab.run_rehearsal(TARGET, EPOCH)
                drive.assert_not_called()
                if pid is None:
                    tidy.assert_not_called()
                    proc.close.assert_not_called()
                else:
                    tidy.assert_called_once_with(channel, proc)
                    proc.close.assert_called_once_with()
                self.assertEqual(report["reason"], "startup_unverified")
                self.assertFalse(report["producer_cleanly_reaped"])

    def test_cleanup_error_latches_not_ready_and_suppresses_final_probe(self):
        ctx, proc = Mock(), Mock(exitcode=0)
        ctx.Process.return_value = proc
        with patch.object(lab, "_windows_host", return_value=True), \
                patch.object(lab.multiprocessing, "get_context", return_value=ctx), \
                patch.object(lab, "_Channel"), \
                patch.object(lab, "_cleanup", return_value=False), \
                patch.object(lab, "_drive", side_effect=lab._Failure("producer_lost")), \
                patch.object(lab, "query_poweroff") as final:
            report = lab.run_rehearsal(TARGET, EPOCH)
        final.assert_not_called()
        self.assertEqual(report["reason"], "cleanup_unverified")
        self.assertFalse(report["producer_cleanly_reaped"])
        self.assertFalse(report["launch_authorized"])

    def test_unavailable_spawn_context_fails_before_worker(self):
        with patch.object(lab, "_windows_host", return_value=True), \
                patch.object(lab.multiprocessing, "get_context", side_effect=ValueError("details")), \
                patch.object(lab, "_Channel") as alloc:
            report = lab.run_rehearsal(TARGET, EPOCH)
        alloc.assert_not_called()
        self.assertEqual(report["reason"], "startup_unverified")
        self.assertFalse(report["producer_cleanly_reaped"])

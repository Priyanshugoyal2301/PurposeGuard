"""Inert FD-control tests: all subprocesses and all child limit calls are fakes."""
import errno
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
from unittest.mock import Mock, patch

from purposeguard import lab_fd_limit as lab


def success():
    return dict(outcome=lab.SUCCESS, effective_rlimits={k: n for k, (_, n) in lab.LIMITS.items()})


class FakeResource:
    RLIM_INFINITY = -1

    def __init__(self):
        self.limits = {}
        self.calls = []
        for name, _ in lab.LIMITS.values():
            setattr(self, name, name)
            self.limits[name] = (-1, -1)

    def getrlimit(self, kind):
        return self.limits[kind]

    def setrlimit(self, kind, bounds):
        self.calls.append((kind, bounds))
        self.limits[kind] = bounds


class FakeOS:
    O_RDONLY, O_NOFOLLOW, O_NONBLOCK = 0, 2, 4

    def __init__(self):
        self.held = {0, 1, 2}
        self.open_attempts = 0
        self.denial = errno.EMFILE
        self.read_results = [lab.FIXTURE, b""]
        self.log = []
        self.uid = 1000

    def geteuid(self):
        return self.uid

    def fstat(self, fd):
        if fd not in self.held:
            raise OSError(errno.EBADF, "inert")
        return None

    def open(self, path, flags):
        assert path == "fixture.bin" and flags == self.O_NOFOLLOW | self.O_NONBLOCK
        self.open_attempts += 1
        if self.open_attempts == 6 and self.denial is not None:
            self.log.append(("deny", self.denial))
            raise OSError(self.denial, "inert")
        fd = next(n for n in range(12) if n not in self.held)
        self.held.add(fd)
        self.log.append(("open", fd))
        return fd

    def close(self, fd):
        self.held.remove(fd)
        self.log.append(("close", fd))

    def read(self, fd, n):
        assert fd == 7 and n in (len(lab.FIXTURE) + 1, 1)
        self.log.append(("read", fd, n))
        return self.read_results.pop(0)


def simulated():
    proc, caps, ns = FakeOS(), FakeResource(), {}
    with patch.dict(sys.modules, {"os": proc, "resource": caps}):
        exec(lab._CHILD_DEFS, ns)  # define fixed trial only; all actions use fakes
    return proc, caps, ns["trial"]


class ChildControlTests(unittest.TestCase):
    def test_exact_sequence_all_five_closes_and_limit_readbacks(self):
        proc, caps, trial = simulated()
        self.assertEqual(trial(), success())
        self.assertEqual(caps.calls, [(name, (n, n)) for name, n in lab.LIMITS.values()])
        self.assertEqual(proc.held, {0, 1, 2})
        self.assertEqual(proc.log, [("open", n) for n in range(3, 8)] + [
            ("deny", errno.EMFILE), ("close", 7), ("open", 7),
            ("read", 7, len(lab.FIXTURE) + 1), ("read", 7, 1),
        ] + [("close", n) for n in range(7, 2, -1)])

    def test_each_lower_inherited_bound_never_raised_or_used(self):
        for name, cap in lab.LIMITS.values():
            for previous in ((cap - 1, cap), (cap - 1, cap - 1)):
                with self.subTest(name=name, previous=previous):
                    proc, caps, trial = simulated()
                    caps.limits[name] = previous
                    self.assertEqual(trial(), dict(outcome="inherited_limit_lower", effective_rlimits=None))
                    self.assertEqual(caps.calls, [])
                    self.assertEqual(proc.log, [])

    def test_missing_standard_fd_extra_fd_root_and_limit_readback(self):
        for mode in ("missing_standard", "extra_fd", "root", "unconfirmed_readback"):
            proc, caps, trial = simulated()
            if mode == "missing_standard":
                proc.held.remove(2)
            elif mode == "extra_fd":
                proc.held.add(4)
            elif mode == "root":
                proc.uid = 0
            else:
                caps.setrlimit = Mock()
            initial = proc.held.copy()
            with self.subTest(mode=mode):
                self.assertEqual(trial(), dict(outcome="control_not_observed", effective_rlimits=None))
                self.assertEqual(proc.held, initial)

    def test_no_denial_wrong_errno_wrong_bytes_and_trailing_bytes(self):
        for mode in ("no_denial", "wrong_errno", "wrong_bytes", "bad_eof", "missing_recovery", "close_not_observed"):
            proc, _, trial = simulated()
            if mode == "no_denial":
                proc.denial = None
            elif mode == "wrong_errno":
                proc.denial = errno.ENFILE
            elif mode == "wrong_bytes":
                proc.read_results[0] = b"other"
            elif mode == "bad_eof":
                proc.read_results[1] = b"x"
            elif mode == "missing_recovery":
                original = proc.open
                def fail_final(path, flags):
                    if proc.open_attempts == 6:
                        raise OSError(errno.EMFILE, "inert")
                    return original(path, flags)
                proc.open = fail_final
            else:
                proc.fstat = lambda _: None
            with self.subTest(mode=mode):
                self.assertEqual(trial(), dict(outcome="control_not_observed", effective_rlimits=None))
                self.assertEqual(proc.held, {0, 1, 2})

    def test_closed_typed_child_receipt(self):
        good = success()
        self.assertEqual(lab._parse_child(lab._canonical(good)), good)
        for outcome in ("inherited_limit_lower", "control_not_observed"):
            value = dict(outcome=outcome, effective_rlimits=None)
            self.assertEqual(lab._parse_child(lab._canonical(value)), value)
        cases = [b"", b"[]", b"\xff", b"{}", b"x" * 1025, b'{"outcome":NaN}',
                 lab._canonical(good) * 2,
                 lab._canonical(good).replace(b'"open_files":8', b'"open_files":8,"open_files":8')]
        for n in (True, 8.0, 7, 9, None, "8"):
            values = dict(good["effective_rlimits"], open_files=n)
            cases.append(lab._canonical(dict(good, effective_rlimits=values)))
        for v in (dict(good, x=1), dict(good, outcome=[]), dict(good, outcome="inherited_limit_lower"),
                  dict(good, effective_rlimits=None), dict(good, effective_rlimits={"open_files": 8})):
            cases.append(lab._canonical(v))
        for raw in cases:
            with self.subTest(raw=raw[:40]), self.assertRaises(ValueError):
                lab._parse_child(raw)


class ProducerTests(unittest.TestCase):
    def test_no_trial_for_args_privilege_or_wrong_platform(self):
        with patch.object(lab, "_child_trial", side_effect=AssertionError("unexpected launch")):
            with patch.object(lab.sys, "platform", "win32"):
                self.assertEqual(lab.probe()["reason"], "unsupported_platform")
            with patch.object(lab.sys, "platform", "linux"), patch.object(lab.os, "geteuid", return_value=0, create=True):
                self.assertEqual(lab.probe()["reason"], "nonroot_required")
            output = io.StringIO()
            with patch.object(sys, "stdout", output):
                self.assertEqual(lab.main(["--anything"]), 2)
            envelope = json.loads(output.getvalue())
            self.assertEqual(envelope["receipt"]["reason"], "unsupported_arguments")
            self.assertEqual(hashlib.sha256(lab._canonical(envelope["receipt"])).hexdigest(), envelope["receipt_sha256"])
            for name in ("launch_authorized", "source_authenticated", "guest_isolation_verified"):
                self.assertIs(envelope["receipt"][name], False)

    @unittest.skipUnless(sys.platform == "linux", "Linux file identity and mode")
    def test_parent_fixture_verification_and_scratch_cleanup(self):
        for mode in ("ok", "extra_entry", "missing", "identical_replacement", "hardlink", "tamper", "symlink"):
            def child(command, **opts):
                self.assertEqual(command, [sys.executable, "-I", "-S", "-B", "-c", lab.CHILD])
                self.assertEqual((opts["env"], opts["timeout"], opts["close_fds"], opts["check"]), ({}, 5, True, False))
                self.assertEqual((opts["stdin"], opts["stderr"]), (subprocess.DEVNULL,) * 2)
                fixture = opts["cwd"] / "fixture.bin"
                self.assertEqual(fixture.read_bytes(), lab.FIXTURE)
                self.assertEqual(stat.S_IMODE(fixture.stat().st_mode), 0o400)
                if mode == "extra_entry":
                    (opts["cwd"] / "extra").touch()
                elif mode == "missing":
                    fixture.unlink()
                elif mode == "identical_replacement":
                    other = opts["cwd"] / "other"
                    other.write_bytes(lab.FIXTURE)
                    other.chmod(0o400)
                    os.replace(other, fixture)
                elif mode == "hardlink":
                    os.link(fixture, opts["cwd"] / "other")
                elif mode == "tamper":
                    fixture.chmod(0o600)
                    fixture.write_bytes(b"X" * len(lab.FIXTURE))
                    fixture.chmod(0o400)
                elif mode == "symlink":
                    fixture.unlink()
                    fixture.symlink_to("receipt.json")
                opts["stdout"].write(lab._canonical(success()))
                return subprocess.CompletedProcess(command, 0)
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as tmp, patch.object(
                lab, "SCRATCH_ROOT", Path(tmp)
            ), patch.object(lab.subprocess, "run", side_effect=child):
                result = lab._child_trial()
                self.assertEqual(result["outcome"], lab.SUCCESS)
                self.assertIs(result["parent_fixture_verified"], mode == "ok")
                self.assertEqual(result["cleanup"], "scratch_path_absent")
                self.assertEqual(list(Path(tmp).iterdir()), [])

    @unittest.skipUnless(sys.platform == "linux", "Linux parent")
    def test_bad_child_timeout_and_parse_failures_leave_no_scratch(self):
        for mode in ("timeout", "garbage", "oversize", "nonzero", "lower"):
            def child(command, **opts):
                if mode == "timeout":
                    raise subprocess.TimeoutExpired(command, 5)
                raw = {"garbage": b"private", "oversize": b"x" * 1025,
                       "nonzero": lab._canonical(success()),
                       "lower": lab._canonical(dict(outcome="inherited_limit_lower", effective_rlimits=None))}[mode]
                opts["stdout"].write(raw)
                return subprocess.CompletedProcess(command, int(mode == "nonzero"))
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as tmp, patch.object(
                lab, "SCRATCH_ROOT", Path(tmp)
            ), patch.object(lab.subprocess, "run", side_effect=child):
                result = lab._child_trial()
                self.assertEqual(result["outcome"], {"timeout": "timeout", "garbage": "invalid_child_receipt",
                    "oversize": "invalid_child_receipt", "nonzero": "child_failed", "lower": "inherited_limit_lower"}[mode])
                self.assertIsNone(result["effective_rlimits"])
                self.assertIsNone(result["parent_fixture_verified"])
                self.assertEqual(result["cleanup"], "scratch_path_absent")
                self.assertEqual(list(Path(tmp).iterdir()), [])

    def test_no_review_status_without_parent_evidence_and_cleanup(self):
        for outcome, verified, cleanup, observed in (
            (lab.SUCCESS, True, "scratch_path_absent", True),
            (lab.SUCCESS, False, "scratch_path_absent", False),
            (lab.SUCCESS, True, "scratch_path_remains", False),
            ("timeout", None, "scratch_path_absent", False),
        ):
            child = dict(lab._result(outcome, success()["effective_rlimits"] if outcome == lab.SUCCESS else None,
                                     verified), cleanup=cleanup)
            with self.subTest(child=child), patch.object(lab.sys, "platform", "linux"), patch.object(
                lab.os, "geteuid", return_value=1000, create=True
            ), patch.object(lab, "_child_trial", return_value=child):
                value = lab.probe()
            self.assertEqual(value["status"], "negative_control_observed_for_review" if observed else "not_ready")
            for flag in ("launch_authorized", "guest_isolation_verified", "source_authenticated"):
                self.assertIs(value[flag], False)


if __name__ == "__main__":
    unittest.main()

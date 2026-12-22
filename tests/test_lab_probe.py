"""Tests for the fixed benign probe; never use real guest or external targets."""
from contextlib import redirect_stdout
import hashlib
from io import StringIO
import json
import os
from pathlib import Path
import tempfile
import subprocess
import sys
import unittest
from unittest.mock import patch

from purposeguard import lab_probe as lab


INTERFACE_HEADER = (
    "Inter-|   Receive |  Transmit\n"
    " face |bytes packets errs drop fifo frame compressed multicast"
    "|bytes packets errs drop fifo colls carrier compressed\n"
)


class LabProbeTests(unittest.TestCase):
    def test_interface_and_route_categories_are_redacted(self):
        head = INTERFACE_HEADER
        lo = " lo: " + " ".join("0" for _ in range(16)) + "\n"
        second = lo.replace("lo:", "scope-fixture:")
        self.assertEqual(lab._interfaces(head + lo), "loopback_only")
        self.assertEqual(lab._interfaces(head + lo + second), "nonloopback_observed")
        self.assertEqual(lab._interfaces(head + second), "loopback_not_observed")
        with self.assertRaises(ValueError):
            lab._interfaces(head + "broken\n")
        v4 = "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n"
        self.assertEqual(lab._routes(v4), "no_rows_observed")
        route = "lo 00000000 00000000 0001 0 0 0 00000000 0 0 0\n"
        self.assertEqual(lab._routes(v4 + route), "loopback_rows_only")
        self.assertEqual(lab._routes(v4 + route.replace("lo", "fixture")), "nonloopback_rows_observed")
        v6 = " ".join("0" * n for n in (32, 2, 32, 2, 32, 8, 8, 8, 8)) + " lo"
        self.assertEqual(lab._routes(v6, ipv6=True), "loopback_rows_only")
        with self.assertRaises(ValueError):
            lab._routes("invalid table", ipv6=True)

    def test_interfaces_reject_partial_headers_and_bad_rows(self):
        row = "lo: " + " ".join("0" for _ in range(16)) + "\n"
        malformed = (
            INTERFACE_HEADER.replace("Transmit", "Other") + row,
            INTERFACE_HEADER.replace("compressed multicast", "compressed") + row,
            INTERFACE_HEADER + row + row,
            INTERFACE_HEADER + row.replace("lo:", "bad/device:"),
            INTERFACE_HEADER + "lo: " + " ".join("0" for _ in range(15)),
            INTERFACE_HEADER + row.replace("0", "18446744073709551616", 1),
            INTERFACE_HEADER + row.replace("0 ", "00 ", 1),
        )
        for text in malformed:
            with self.subTest(text=text), self.assertRaises(ValueError):
                lab._interfaces(text)

    def test_ipv6_route_prefix_lengths_are_bounded(self):
        fields = ["0" * n for n in (32, 2, 32, 2, 32, 8, 8, 8, 8)] + ["lo"]
        for index in (1, 3):
            with self.subTest(index=index):
                fields[index] = "80"
                self.assertEqual(lab._routes(" ".join(fields), ipv6=True), "loopback_rows_only")
                fields[index] = "81"
                with self.assertRaises(ValueError):
                    lab._routes(" ".join(fields), ipv6=True)
                fields[index] = "00"

    def test_ipv4_routes_fail_closed_on_malformed_columns(self):
        header = "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n"
        row = "lo 00000000 00000000 0001 0 0 0 00000000 0 0 0"
        for malformed in (
            "Iface Destination Gateway Flags\n" + row,
            header + row.replace("00000000", "BAD", 1),
            header + row.replace("0001", "flag"),
            header + row.replace(" 0 0 0 ", " 0 unknown 0 ", 1),
        ):
            with self.subTest(malformed=malformed), self.assertRaises(ValueError):
                lab._routes(malformed)

    def test_only_selected_share_types_are_in_scope(self):
        row = "15 14 0:1 / /private-name rw - {} fixture-path rw\n"
        self.assertEqual(lab._mounts(row.format("tmpfs")), "no_selected_share_observed")
        self.assertEqual(lab._mounts(row.format("vboxsf")), "selected_share_observed")
        with self.assertRaises(ValueError):
            lab._mounts("")

    def test_mountinfo_fail_closed_on_malformed_halves(self):
        rows = (
            "junk - tmpfs fixture rw",
            "1 0 bad-device / /mount rw - tmpfs fixture rw",
            "1 xx 0:1 / /mount rw - tmpfs fixture rw",
            "1 0 0:1 not-absolute /mount rw - tmpfs fixture rw",
            "1 0 0:1 / /mount invalid - tmpfs fixture rw",
            "1 0 0:1 / /mount rw invalid:token - tmpfs fixture rw",
            "1 0 0:1 / /mount rw - tmpfs fixture rw trailing",
            "1 0 0:1 / /mount rw - tmpfs fixture rw,,",
            "1 0 0:1 / /mount rw - tmpfs fixture rw\n1 0 0:1 / /other rw - tmpfs fixture rw",
        )
        for row in rows:
            with self.subTest(row=row), self.assertRaises(ValueError):
                lab._mounts(row)

    def test_mount_ids_are_numeric_unique_and_canonical(self):
        valid = "8 0 0:1 / /mount rw - tmpfs fixture rw"
        self.assertEqual(lab._mounts(valid), "no_selected_share_observed")
        for invalid in (
            valid.replace("8 0 ", "08 0 ", 1),
            valid.replace("8 0 ", "8 00 ", 1),
            valid.replace("8 0 ", "0 0 ", 1),
            valid + "\n" + valid.replace("/mount", "/other", 1),
            valid + "\n" + valid.replace("8 0 ", "08 0 ", 1),
        ):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                lab._mounts(invalid)

    def test_windows_and_cli_other_arguments_do_not_probe(self):
        with patch.object(lab.sys, "platform", "win32"), patch.object(
            lab, "_observations", side_effect=AssertionError("unexpected OS reads")
        ), patch.object(lab, "_child_trial", side_effect=AssertionError("unexpected child")):
            result = lab.probe()
        self.assertEqual(result["status"], "not_ready")
        self.assertEqual(result["reason"], "unsupported_platform")
        self.assertFalse(result["launch_authorized"])
        self.assertTrue(all(value == "unavailable" for value in result["local_observations"].values()))
        output = StringIO()
        with patch.object(lab, "probe", side_effect=AssertionError("unexpected probe")), redirect_stdout(output):
            self.assertEqual(lab.main(["private-argument"]), 2)
        self.assertNotIn("private-argument", output.getvalue())

    def test_complete_local_observations_never_authorize(self):
        observations = dict(
            proc_interfaces="loopback_only", proc_ipv4_routes="no_rows_observed",
            proc_ipv6_routes="loopback_rows_only", proc_selected_share_filesystems="no_selected_share_observed",
            fixed_null_device_metadata="expected_character_device",
        )
        child = dict(status="completed", effective_rlimits={key: value for key, (_, value) in lab.LIMITS.items()},
                     fixture_round_trip=True, cleanup="scratch_path_absent")
        with patch.object(lab.sys, "platform", "linux"), patch.object(
            lab, "_observations", return_value=observations
        ), patch.object(lab, "_child_trial", return_value=child):
            result = lab.probe()
            self.assertEqual(result["status"], "local_observations_complete_for_review")
            self.assertFalse(result["launch_authorized"])
            self.assertFalse(result["guest_isolation_verified"])
            observations["proc_ipv6_routes"] = lab.UNAVAILABLE
            self.assertEqual(lab.probe()["status"], "not_ready")
            observations["proc_ipv6_routes"] = "no_rows_observed"
            child["cleanup"] = "scratch_path_remains"
            self.assertEqual(lab.probe()["status"], "not_ready")

    def test_timeout_cleans_private_scratch_and_does_not_echo_path(self):
        folders = []
        def timeout(_command, **options):
            folders.append(options["cwd"])
            self.assertEqual(options["env"], {})
            self.assertEqual(options["timeout"], lab.WALL_TIMEOUT_SECONDS)
            raise subprocess.TimeoutExpired("private details", lab.WALL_TIMEOUT_SECONDS)
        with tempfile.TemporaryDirectory() as permitted, patch.object(
            lab, "SCRATCH_ROOT", Path(permitted)
        ), patch.object(lab.subprocess, "run", side_effect=timeout):
            result = lab._child_trial()
        self.assertEqual(result["status"], "timeout")
        self.assertIsNone(result["effective_rlimits"])
        self.assertEqual(result["cleanup"], "scratch_path_absent")
        self.assertTrue(folders and not folders[0].exists())
        self.assertNotIn(str(folders[0]), json.dumps(result))

    def test_duplicate_child_receipt_fields_fail_closed(self):
        values = json.dumps({key: cap for key, (_, cap) in lab.LIMITS.items()})
        duplicate_outer = f'{{"effective_rlimits":{values},"effective_rlimits":{values}}}'
        duplicate_inner = '{"effective_rlimits":{"cpu_seconds":2,' + values[1:] + '}'
        for invalid in (duplicate_outer, duplicate_inner):
            def pretend_child(_command, **options):
                options["stdout"].write(invalid.encode("ascii"))
                (options["cwd"] / "output.bin").write_bytes(lab.FIXTURE)
                return subprocess.CompletedProcess([], 0)
            with self.subTest(invalid=invalid), tempfile.TemporaryDirectory() as permitted, patch.object(
                lab, "SCRATCH_ROOT", Path(permitted)
            ), patch.object(lab.subprocess, "run", side_effect=pretend_child):
                result = lab._child_trial()
                self.assertEqual(result["status"], "failed")
                self.assertIsNone(result["effective_rlimits"])
                self.assertEqual(result["cleanup"], "scratch_path_absent")

    def test_scratch_root_does_not_follow_environment_or_tempfile_cache(self):
        tried = []
        with tempfile.TemporaryDirectory() as outer:
            pinned, redirected = (Path(outer) / name for name in ("pinned", "redirected"))
            pinned.mkdir()
            redirected.mkdir()
            override = {key: str(redirected) for key in ("TMPDIR", "TEMP", "TMP")}
            def see_child(path):
                tried.append(path)
                self.assertEqual(path.parent, pinned)
                return lab._child_result("failed")
            with patch.object(lab, "SCRATCH_ROOT", pinned), patch.dict(
                os.environ, override
            ), patch.object(tempfile, "tempdir", str(redirected)), patch.object(
                lab, "_run_fixed", side_effect=see_child
            ):
                result = lab._child_trial()
            self.assertEqual(result["cleanup"], "scratch_path_absent")
            self.assertEqual(len(tried), 1)
            self.assertFalse(tried[0].exists())
            self.assertFalse(any(redirected.iterdir()))

    def test_actual_cli_receipt_digest_and_fail_closed_status(self):
        command = [sys.executable, "-B", "-m", "purposeguard.lab_probe"]
        run = subprocess.run(command, capture_output=True, timeout=20)
        result = json.loads(run.stdout)
        receipt = result["receipt"]
        digest = hashlib.sha256(json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        self.assertEqual(result["receipt_sha256"], digest)
        self.assertFalse(receipt["launch_authorized"])
        self.assertFalse(receipt["guest_isolation_verified"])
        self.assertEqual(len(run.stdout.splitlines()), 1)
        self.assertFalse(run.stderr)
        self.assertEqual(run.returncode, 0 if receipt["status"] == "local_observations_complete_for_review" else 2)
        if sys.platform == "linux":
            child = receipt["fixed_child"]
            self.assertEqual(child["status"], "completed")
            self.assertTrue(child["fixture_round_trip"])
            self.assertEqual(child["cleanup"], "scratch_path_absent")
            self.assertEqual(child["effective_rlimits"].keys(), lab.LIMITS.keys())
            for key, observed in child["effective_rlimits"].items():
                self.assertGreater(observed, 0)
                self.assertLessEqual(observed, lab.LIMITS[key][1])
        else:
            self.assertEqual(receipt["reason"], "unsupported_platform")
            self.assertEqual(receipt["fixed_child"]["status"], "not_started")

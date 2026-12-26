"""Stage-cost pilot correctness: independently derived benign bytes and synthetic timing only."""
from contextlib import redirect_stdout, redirect_stderr
from io import StringIO
import json
from copy import deepcopy
from pathlib import Path
import tempfile
import subprocess
import sys
import unittest
from unittest.mock import patch

from purposeguard import audit_stage_cost as pilot


GROUPS = ("pgm.preview", "pgm.export", "schema.preview", "schema.export")
ARMS = tuple("ABCD")
WILLIAMS = tuple(tuple(s) for s in ("ABDC", "BCAD", "CDBA", "DACB"))
PGM = b'{"format": "P5", "height": 2, "maxval": 255, "width": 3}'
SCHEMA = b'{"error_count":0,"keywords":[],"valid":true}\n'


def invoke(args):
    stdout, stderr = StringIO(), StringIO()
    with redirect_stdout(stdout), redirect_stderr(stderr):
        code = pilot.main(args)
    return code, json.loads(stdout.getvalue()), stderr.getvalue()


class AuditStageCostTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.results = {}
        cls.real_calls = []
        real = pilot._run_arm

        def record(workflow, arm, *args):
            cls.real_calls.append((workflow, arm))
            result = real(workflow, arm, *args)
            cls.results[workflow, arm] = result
            return result

        with tempfile.TemporaryDirectory() as tmp, patch.object(tempfile, "tempdir", tmp), \
                patch.object(pilot, "_run_arm", side_effect=record), patch.object(
                        pilot.time, "perf_counter_ns", side_effect=AssertionError("no measurement")), \
                patch.object(pilot, "replay", wraps=pilot.replay) as replay, \
                patch.object(pilot, "render_report", wraps=pilot.render_report) as render:
            cls.check = invoke(["--check-only"])
            cls.leftovers = list(Path(tmp).iterdir())
            cls.stage_counts = (replay.call_count, render.call_count)

    def test_check_only_exercises_every_arm_and_never_uses_measurement_clock(self):
        code, out, stderr = self.check
        self.assertEqual((code, stderr), (0, ""))
        self.assertEqual(out, {"status": "functional_checks_passed", "timed": False})
        self.assertCountEqual(self.real_calls, [(group, arm) for group in GROUPS for arm in ARMS])
        self.assertEqual(self.leftovers, [])
        self.assertEqual(self.stage_counts, (8, 4))

    def test_all_arms_independent_functional_and_audit_oracles(self):
        yes = "conforms_on_observed_trace"
        for group in GROUPS:
            family, mode = group.split(".")
            summary = json.loads(PGM if family == "pgm" else SCHEMA)
            raw = PGM if family == "pgm" else SCHEMA
            observed = [("file_read", "image-input")] if family == "pgm" else [
                ("file_read", "schema"), ("file_read", "instance")]
            export_name = "image-catalog.json" if family == "pgm" else "report.json"
            if mode == "export":
                observed.append(("file_write", "image-catalog" if family == "pgm" else "report"))
            for arm in ARMS:
                with self.subTest(group=group, arm=arm):
                    out = self.results[group, arm]
                    actual, body, names, initial, final = out["functional"]
                    self.assertEqual(actual, summary)
                    self.assertEqual(body, raw if mode == "export" else None)
                    self.assertEqual(names, (export_name,) if mode == "export" else ())
                    self.assertEqual(initial, final)
                    self.assertIs(out["clean"], True)
                    self.assertEqual([(e["op"], e["resource_id"]) for e in out["events"]],
                                     [] if arm == "A" else observed)
                    if arm != "A":
                        self.assertEqual(json.loads(out["manifest_raw"]), out["manifest"])
                        self.assertEqual([json.loads(x) for x in out["trace_raw"].splitlines()], out["events"])
                    else:
                        self.assertIsNone(out["manifest_raw"])
                        self.assertIsNone(out["trace_raw"])
                    if arm in "AB":
                        self.assertIsNone(out["report"])
                    else:
                        wanted = ({"read_input": (yes, ["e1"])} if family == "pgm" else
                                  {"schema_read": (yes, ["e1"]), "instance_read": (yes, ["e2"])})
                        write_rule = ("export_output" if mode == "export" else "preview_no_output") if family == "pgm" else "report_write"
                        wanted[write_rule] = (yes, [f"e{len(observed)}"]) if mode == "export" else ("inconclusive", [])
                        self.assertEqual({f["rule_id"]: (f["verdict"], f["event_ids"]) for f in out["report"]["findings"]}, wanted)
                    if arm == "D":
                        self.assertIn("Run coverage", out["html"])
                        self.assertIn("default-src 'none'", out["html"])
                    else:
                        self.assertIsNone(out["html"])

    def test_tampered_results_rejected(self):
        result = self.results["schema.export", "D"]
        for key, value in (("clean", False), ("manifest_raw", b"{}"), ("trace_raw", b"{}"),
                           ("events", []), ("html", ""), ("functional", ({}, None, (), (), ()))):
            with self.subTest(key=key), self.assertRaises((ValueError, KeyError, TypeError)):
                pilot._verify("schema.export", "D", dict(result, **{key: value}))
        bad = deepcopy(result)
        bad["report"]["findings"][0]["event_ids"] = ["e99"]
        with self.assertRaises(ValueError):
            pilot._verify("schema.export", "D", bad)

    def test_changed_fixed_image_and_dependency_fail_redacted_clean(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(tempfile, "tempdir", tmp):
            root = Path(tmp)
            image = root / "private-image.pgm"
            image.write_bytes(b"P5\n3 2\n255\n\x00\x01\x02\x03\x04x")
            with patch.object(pilot, "IMAGE", image):
                code, out, err = invoke(["--check-only"])
            self.assertEqual(code, 2)
            self.assertNotIn("private", json.dumps(out) + err)
            self.assertEqual(list(root.iterdir()), [image])
            with patch.object(pilot, "version", return_value="0.0"), patch.object(pilot, "_run_arm") as run:
                self.assertEqual(invoke(["--check-only"])[0], 2)
                run.assert_not_called()
            self.assertEqual(list(root.iterdir()), [image])

    def test_actual_fixed_entry_point_check_only_and_rejected_argument(self):
        for args, expected_status, expected_code in ((["--check-only"], "functional_checks_passed", 0),
                (["--private-example"], "invalid", 2)):
            proc = subprocess.run([sys.executable, "-B", "-m", "purposeguard.audit_stage_cost", *args],
                                  capture_output=True, timeout=30)
            self.assertEqual(proc.returncode, expected_code)
            self.assertEqual(proc.stderr, b"")
            receipt = json.loads(proc.stdout)
            self.assertEqual(receipt["status"], expected_status)
            self.assertIs(receipt["timed"], False)
            self.assertNotIn(b"private-example", proc.stdout)

    def test_unsupported_arguments_never_start_work_or_echo_values(self):
        with patch.object(pilot, "_run_arm", side_effect=AssertionError) as work:
            for args in (["--check-only", "--check-only"], ["/private/secret"],
                         ["--input", "private-file"], ["--check-only", "A"]):
                with self.subTest(args=args):
                    code, out, err = invoke(args)
                    self.assertEqual(code, 2)
                    self.assertNotIn("private", json.dumps(out) + err)
            work.assert_not_called()

    def test_balanced_williams_order_positions_and_directed_adjacency(self):
        for group in GROUPS:
            orders = [tuple(pilot._order(group, n)) for n in range(1, 25)]
            self.assertEqual(set(orders), set(WILLIAMS))
            for index in range(0, 24, 4):
                rows = orders[index:index + 4]
                for position in range(4):
                    self.assertCountEqual([r[position] for r in rows], ARMS)
                self.assertCountEqual([(a, b) for r in rows for a, b in zip(r, r[1:])],
                                      [(a, b) for a in ARMS for b in ARMS if a != b])


    def _timing_inputs(self):
        """Distinct signed deltas force independent paired statistics and order checking."""
        expected_calls, ticks, durations = [], [], {}
        for group in GROUPS:
            for n in range(1, 5):
                expected_calls.extend((group, a) for a in WILLIAMS[(n - 1) % 4])
            for n in range(1, 25):
                order = WILLIAMS[(n - 1) % 4]
                expected_calls.extend((group, a) for a in order)
                # B-A traverses -12..11, C-B traverses reversed, D-C varies sharply.
                row = dict(A=100 + n * 5, B=88 + n * 6,
                           C=131 + n * 3, D=110 + n * 7)
                durations[group, n] = row
                for arm in order:
                    ticks.extend([0, row[arm]])
        return expected_calls, ticks, durations

    def _check_summary(self, summary, durations):
        self.assertEqual(set(summary), {"arms", "deltas"})
        for arm in ARMS:
            samples = sorted(row[arm] for row in durations)
            self.assertEqual(summary["arms"][arm], {"median_ns": (samples[11] + samples[12]) / 2,
                                                   "p95_ns": samples[22]})
        for hi, lo in (("B", "A"), ("C", "B"), ("D", "C"), ("D", "A")):
            samples = sorted(row[hi] - row[lo] for row in durations)
            self.assertEqual(summary["deltas"][hi + "-" + lo], {
                "median_ns": (samples[11] + samples[12]) / 2,
                "q1_ns": samples[5], "q3_ns": samples[17], "iqr_ns": samples[17] - samples[5]})


    def test_schedule_fake_elapsed_rows_and_all_paired_statistics(self):
        expected, ticks, durations = self._timing_inputs()
        with patch.object(pilot, "_run_arm", side_effect=lambda w, a, *_: self.results[w, a]) as work, \
                patch.object(pilot, "_verify"), patch.object(pilot.time, "perf_counter_ns", side_effect=ticks) as clock:
            code, out, err = invoke([])
        self.assertEqual((code, err), (0, ""))
        self.assertEqual([c.args[:2] for c in work.call_args_list], expected)
        self.assertEqual(clock.call_count, 4 * 24 * 4 * 2)
        self.assertEqual(out["protocol"], "PG-PERF-0002")
        self.assertEqual(out["status"], "measured")
        self.assertIs(out["timed"], True)
        for group in GROUPS:
            block = out["workflows"][group]
            self.assertEqual(len(block["blocks"]), 24)
            for n, row in enumerate(block["blocks"], 1):
                self.assertEqual(row["block"], n)
                self.assertEqual(row["order"], list(WILLIAMS[(n - 1) % 4]))
                for arm in ARMS:
                    info = row["arms"][arm]
                    self.assertIs(info["verified"], True)
                    self.assertEqual(info["elapsed_ns"], durations[group, n][arm])
                    expected_events = 0 if arm == "A" else (1 if group.startswith("pgm") else 2) + group.endswith("export")
                    self.assertEqual(info["event_count"], expected_events)
                    for key in ("trace_bytes", "manifest_bytes"):
                        self.assertEqual(info[key] > 0, arm != "A")
            self._check_summary(block["summary"], [durations[group, n] for n in range(1, 25)])

    def test_partial_failure_preserves_preceding_blocks_and_rejected_arm(self):
        expected, ticks, _ = self._timing_inputs()
        # First workflow warmups and first measured block pass; next B fails verification.
        checks = 0
        def verify(*args):
            nonlocal checks
            checks += 1
            if checks == 21:
                raise ValueError("/private/pinned-input")
        with patch.object(pilot, "_run_arm", side_effect=lambda w, a, *_: self.results[w, a]), \
                patch.object(pilot, "_verify", side_effect=verify), patch.object(
                    pilot.time, "perf_counter_ns", side_effect=ticks):
            code, out, err = invoke([])
        self.assertEqual(code, 2)
        self.assertEqual(out["status"], "invalid")
        self.assertNotIn("summary", json.dumps(out))
        self.assertNotIn("private", json.dumps(out) + err)
        self.assertEqual(len(out["completed_blocks"][GROUPS[0]]), 1)
        self.assertEqual(out["failed_at"], dict(workflow=GROUPS[0], phase="measured", block=2, arm="B"))
        self.assertEqual(out["partial_block"]["arms"]["B"]["verified"], False)
        self.assertGreater(out["partial_block"]["arms"]["B"]["elapsed_ns"], 0)


    def test_invalid_clocks_cannot_form_elapsed_record(self):
        for clock_values in ([1, 1], [2, 1], [0, False], [-1, 1], [0, None]):
            with self.subTest(clock_values=clock_values), patch.object(
                    pilot, "_run_arm", side_effect=lambda w, a, *_: self.results[w, a]), patch.object(
                    pilot, "_verify"), patch.object(pilot.time, "perf_counter_ns", side_effect=clock_values):
                code, out, _ = invoke([])
                self.assertEqual(code, 2)
                self.assertEqual(out["partial_block"]["arms"], {})
                self.assertTrue(all(not row for row in out["completed_blocks"].values()))


if __name__ == "__main__":
    unittest.main()

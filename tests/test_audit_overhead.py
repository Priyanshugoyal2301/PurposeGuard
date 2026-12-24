"""One benign fixed-workload oracle plus orchestration checks with a fake clock."""
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from purposeguard import audit_overhead as pilot


def invoke(args):
    stream = io.StringIO()
    with contextlib.redirect_stdout(stream):
        code = pilot.main(args)
    return code, json.loads(stream.getvalue())


class AuditOverhead(unittest.TestCase):
    def test_actual_untimed_arms_match_artifact_and_direct_rule_oracles(self):
        with patch.object(pilot.time, "perf_counter_ns", side_effect=AssertionError):
            for mode in ("preview", "export"):
                baseline = pilot._run_arm(mode, "baseline")
                audited = pilot._run_arm(mode, "audit")
                self.assertEqual(baseline[:2], audited[:2])
                self.assertEqual(baseline[0], {"format": "P5", "height": 2, "width": 3, "maxval": 255})
                if mode == "preview":
                    self.assertIsNone(baseline[1])
                else:
                    self.assertEqual(baseline[1], b'{"format": "P5", "height": 2, "maxval": 255, "width": 3}')
                for arm, result in (("baseline", baseline), ("audit", audited)):
                    pilot._verify(mode, arm, result)
                outcomes = {f["rule_id"]: (f["verdict"], f["event_ids"]) for f in audited[2]["findings"]}
                self.assertEqual(outcomes["read_input"], ("conforms_on_observed_trace", ["e1"]))
                self.assertEqual(outcomes.get("preview_no_output", outcomes.get("export_output")),
                                 ("inconclusive", []) if mode == "preview" else ("conforms_on_observed_trace", ["e2"]))
                self.assertIn("Run coverage", audited[3])

    def test_cli_check_only_four_calls_no_timing_and_unsupported_args_not_echoed(self):
        with patch.object(pilot, "_run_arm", wraps=pilot._run_arm) as run, patch.object(
                pilot.time, "perf_counter_ns", side_effect=AssertionError):
            self.assertEqual(invoke(["--check-only"]), (0, {"status": "functional_checks_passed", "timed": False}))
            rejected = ["--input", "/private/sensitive"]
            self.assertEqual(invoke(rejected), (2, {"error": "unsupported_arguments"}))
            self.assertEqual(invoke(["--check-only", "--check-only"]), (2, {"error": "unsupported_arguments"}))
            self.assertEqual([c.args for c in run.call_args_list], [
                (mode, arm) for mode in ("preview", "export") for arm in ("baseline", "audit")])

    def test_changed_fixture_rejected_without_leaks_or_scratch_leftovers(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            image = root / "private-path.pgm"
            fixture = pilot.IMAGE.read_bytes()
            with patch.object(pilot, "IMAGE", image), patch.object(tempfile, "tempdir", str(root)):
                for data in (fixture[:-1], fixture[:-1] + b"x", b"x" * 129):
                    image.write_bytes(data)
                    self.assertEqual(invoke(["--check-only"]), (2, {"error": "fixed_pilot_failed", "status": "invalid"}))
                    self.assertEqual(list(root.iterdir()), [image])

    def test_reject_wrong_evidence_missing_report_html_and_bad_output(self):
        summary, output, report, html = pilot._run_arm("export", "audit")
        for bad in ((summary, output, report, ""), (summary, b"changed", report, html),
                    (summary, output, dict(report, coverage_gaps=["missing"]), html),
                    (summary, output, dict(report, run_health="partial"), html),
                    (summary, output, dict(report, findings=[]), html)):
            with self.assertRaises(ValueError):
                pilot._verify("export", "audit", bad)
        report["findings"][0]["event_ids"] = ["e1"]
        with self.assertRaises(ValueError):
            pilot._verify("export", "audit", (summary, output, report, html))

    def test_baseline_never_writes_audit_files_and_no_persisted_scratch(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(tempfile, "tempdir", tmp):
            with patch.object(pilot, "replay", side_effect=AssertionError), patch.object(
                    Path, "write_text", side_effect=AssertionError), patch.object(pilot, "render_report", side_effect=AssertionError):
                for mode in pilot.MODES:
                    pilot._run_arm(mode, "baseline")
                    self.assertEqual(list(Path(tmp).iterdir()), [])
            with patch.object(pilot, "replay", side_effect=OSError("/private/path")):
                self.assertEqual(invoke(["--check-only"]), (2, {"error": "fixed_pilot_failed", "status": "invalid"}))
                self.assertEqual(list(Path(tmp).iterdir()), [])

    def test_fixed_schedule_and_paired_not_marginal_median(self):
        durations = [(100, 103), (200, 180), (300, 304)] * 7
        expected_calls = []
        ticks = []
        for mode in ("preview", "export"):
            first = ("baseline", "audit") if mode == "preview" else ("audit", "baseline")
            for count in (3, 21):
                for i in range(count):
                    order = first if i % 2 == 0 else first[::-1]
                    expected_calls.extend((mode, arm) for arm in order)
                    if count == 21:
                        for arm in order:
                            ticks.extend([0, durations[i][int(arm == "audit")]])
        with patch.object(pilot, "_run_arm", return_value=None) as run, patch.object(
                pilot, "_verify") as verify, patch.object(pilot.time, "perf_counter_ns", side_effect=ticks) as clock:
            code, output = invoke([])
        self.assertEqual(code, 0)
        self.assertEqual(expected_calls, [c.args for c in run.call_args_list])
        self.assertEqual(verify.call_count, 96)
        self.assertEqual(clock.call_count, 168)
        for mode, block in output["workflows"].items():
            self.assertEqual(block["summary"], dict(baseline_median_ns=200, audit_median_ns=180,
                delta_median_ns=3, delta_q1_ns=-20, delta_q3_ns=4, delta_iqr_ns=24))
            for i, row in enumerate(block["pairs"]):
                base, audit = durations[i]
                first = ("baseline", "audit") if mode == "preview" else ("audit", "baseline")
                self.assertEqual(row, dict(pair=i + 1, order=list(first if i % 2 == 0 else first[::-1]),
                                           baseline_ns=base, audit_ns=audit, delta_ns=audit - base))

    def test_timed_failure_retains_only_completed_pairs_no_summary_or_private_text(self):
        # Warmups and only the first measured pair succeed. Fail on preview pair 2, audit.
        with patch.object(pilot, "_verify"), patch.object(pilot, "_run_arm",
                side_effect=[None] * 8 + [OSError("/private/secret")]), patch.object(
                pilot.time, "perf_counter_ns", side_effect=[0, 20, 20, 36, 40]):
            code, output = invoke([])
        self.assertEqual(code, 2)
        self.assertEqual(output, dict(error="fixed_pilot_failed", status="invalid",
            completed_pairs={"preview": [dict(pair=1, order=["baseline", "audit"], baseline_ns=20,
                audit_ns=16, delta_ns=-4)], "export": []},
            failed_at=dict(workflow="preview", phase="measured", pair=2, arm="audit")))

    def test_prior_arm_result_is_released_outside_successor_timing_window(self):
        # Keep no result in orchestration: report/HTML teardown must not be
        # charged to the next arm. Avoid relying on GC finalizer timing.
        import weakref
        last = None
        clock_reads = 0

        class Token:
            pass

        def arm(*_):
            nonlocal last
            token = Token()
            last = weakref.ref(token)
            return token

        def clock():
            nonlocal clock_reads
            if clock_reads % 2 == 0:
                self.assertIsNone(last())
            else:
                self.assertIsNotNone(last())
            clock_reads += 1
            return clock_reads

        with patch.object(pilot, "_run_arm", new=arm), patch.object(pilot, "_verify", new=lambda *_: None), patch.object(
                pilot.time, "perf_counter_ns", new=clock):
            self.assertEqual(invoke([])[0], 0)
        self.assertEqual(clock_reads, 168)

    def test_missing_or_nonpositive_time_cannot_form_a_pair(self):
        for end in (None, False, 9, 10):
            with patch.object(pilot, "_run_arm"), patch.object(pilot, "_verify"), patch.object(
                    pilot.time, "perf_counter_ns", side_effect=[10, end]):
                code, output = invoke([])
            self.assertEqual(code, 2)
            self.assertEqual(output["completed_pairs"], {"preview": [], "export": []})


if __name__ == "__main__":
    unittest.main()

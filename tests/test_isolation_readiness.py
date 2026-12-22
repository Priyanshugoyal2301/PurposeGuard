"""Offline assertions against fabricated controls, not actual isolation evidence."""
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from purposeguard.isolation_readiness import MAX_BYTES, review


CONTROLS = (
    "external_network_disabled", "host_shares_absent", "disposable_image_clean",
    "host_credentials_absent", "runtime_bounded", "cpu_bounded", "memory_bounded",
    "process_count_bounded", "storage_bounded", "output_bounded",
    "artifact_export_sanitized", "artifact_export_bounded", "artifact_export_one_way",
    "teardown_qualified",
)


def _record():
    binding = dict(guest_id="fixture-guest", image_id="fixture-image",
                   config_id="fixture-config", run_id="fixture-run")
    return dict(
        schema_version="1.0", simulated=True, identity=binding,
        review_at="2026-12-22T09:00:00Z", controls=[
            dict(control_id=name, identity=dict(binding), asserted=True,
                 asserted_by="fixture-assertion", observer_id="fixture-observer",
                 observation="verified", observed_at="2026-12-22T08:55:00Z",
                 expires_at="2026-12-22T09:05:00Z")
            for name in CONTROLS
        ],
    )


class IsolationReadinessTests(unittest.TestCase):
    def require_issue(self, record, control, code):
        result = review(record)
        self.assertEqual(result["status"], "not_ready")
        self.assertFalse(result["launch_authorized"])
        self.assertIn(dict(control_id=control, code=code), result["issues"])

    def test_complete_simulated_evidence_only_eligible_for_review(self):
        record = _record()
        result = review(record)
        self.assertEqual(result["status"], "evidence_complete_for_review")
        self.assertTrue(result["simulated_only"])
        self.assertFalse(result["launch_authorized"])
        self.assertIn("No actual guest was checked", result["limitation"])
        self.assertEqual(result["issues"], [])
        record["controls"].reverse()
        self.assertEqual(review(record), result)

    def test_each_required_control_is_checked(self):
        for control in CONTROLS:
            with self.subTest(control=control):
                record = _record()
                record["controls"] = [c for c in record["controls"] if c["control_id"] != control]
                self.require_issue(record, control, "missing_control")

    def test_unknown_duplicate_or_conflicting_control_fails(self):
        record = _record()
        record["controls"].append(deepcopy(record["controls"][0]))
        self.require_issue(record, CONTROLS[0], "duplicate_control")
        record["controls"][-1]["observation"] = "conflicting"
        self.require_issue(record, CONTROLS[0], "observation_conflicting")
        record["controls"][-1]["control_id"] = "private-unknown-control"
        result = review(record)
        self.require_issue(record, "", "unknown_control")
        self.assertNotIn("private-unknown-control", json.dumps(result))

    def test_observation_independence_assertion_and_status(self):
        for key, value, issue in [
            ("observer_id", "fixture-assertion", "observer_not_independent"),
            ("asserted", False, "not_asserted"), ("observation", "failed", "observation_failed"),
            ("observation", "unknown", "observation_unknown"),
        ]:
            with self.subTest(issue=issue):
                record = _record()
                record["controls"][0][key] = value
                self.require_issue(record, CONTROLS[0], issue)

    def test_guest_image_configuration_and_run_binding(self):
        for field in ("guest_id", "image_id", "config_id", "run_id"):
            with self.subTest(field=field):
                record = _record()
                record["controls"][0]["identity"][field] = "fixture-different"
                self.require_issue(record, CONTROLS[0], "identity_mismatch")

    def test_observation_timestamps_stale_future_and_inverted(self):
        for field, timestamp, issue in [
            ("expires_at", "2026-12-22T08:59:59Z", "stale_observation"),
            ("observed_at", "2026-12-22T09:00:01Z", "future_observation"),
            ("expires_at", "2026-12-22T08:54:59Z", "invalid_observation_interval"),
        ]:
            with self.subTest(issue=issue):
                record = _record()
                record["controls"][0][field] = timestamp
                self.require_issue(record, CONTROLS[0], issue)
        boundary = _record()
        boundary["controls"][0]["observed_at"] = boundary["review_at"]
        boundary["controls"][0]["expires_at"] = boundary["review_at"]
        self.assertEqual(review(boundary)["status"], "evidence_complete_for_review")

    def test_malformed_or_nonsimulated_fails_generically(self):
        base = _record()
        values = [None, [], dict(base, simulated=False), dict(base, simulated=1),
                  dict(base, schema_version="2.0"), dict(base, private_data="private-value"),
                  dict(base, review_at="2026-02-30T09:00:00Z"),
                  dict(base, review_at="2026-12-22T09:00:00+00:00"),
                  dict(base, controls=[base["controls"][0]] * 100),
                  dict(base, controls=[dict(base["controls"][0], observation="private-value")])]
        for invalid in values:
            with self.subTest(record_type=type(invalid).__name__):
                result = review(invalid)
                self.assertEqual(result["status"], "not_ready")
                self.assertEqual(result["reason"], "invalid_record")
                self.assertEqual(result["issues"], [])
                self.assertFalse(result["launch_authorized"])
                self.assertNotIn("private-value", json.dumps(result))

    def test_actual_cli_redaction_and_fail_closed_exit(self):
        cmd = [sys.executable, "-B", "-m", "purposeguard.isolation_readiness"]
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "private-readiness-path.json"
            record = _record()
            fresh = json.dumps(record)
            record["controls"][0]["observation"] = "unknown"
            for data, code in [
                (fresh, 0), (json.dumps(record), 2),
                (fresh.replace('"simulated": true', '"simulated": true, "simulated": true', 1), 2),
                (" " * (MAX_BYTES + 1), 2), (None, 2),
            ]:
                if data is None:
                    path.unlink()
                else:
                    path.write_text(data, encoding="utf-8")
                run = subprocess.run(cmd + ["--record", str(path)], capture_output=True, text=True, timeout=15)
                self.assertEqual(run.returncode, code)
                result = json.loads(run.stdout)
                self.assertEqual(result["status"], "evidence_complete_for_review" if code == 0 else "not_ready")
                self.assertFalse(result["launch_authorized"])
                self.assertNotIn("private-readiness-path", run.stdout + run.stderr)
                self.assertNotIn("fixture-guest", run.stdout)
                self.assertFalse(run.stderr)

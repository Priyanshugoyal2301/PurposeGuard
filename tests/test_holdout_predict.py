"""Prediction plumbing tests; no H1 workload execution or primary comparison."""
from hashlib import sha256
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from purposeguard import holdout_capture as cap
from purposeguard import holdout_predict as hp


def artificial(family, health="complete"):
    events = [dict(schema_version="1.0", run_id="raw-diagnostic", actor_id=cap.ACTORS[family],
                   event_id=f"e{n}", sequence=n, elapsed_ns=999 + n, op=op, resource_id=role,
                   result="success", observer=cap.OBSERVER[family])
              for n, (op, role) in enumerate(cap.OPS[family], 1)]
    return dict(run_id="raw-diagnostic", forbidden_key="do-not-emit", run_health=health, events=events)


class HoldoutPredictTests(unittest.TestCase):
    def test_actual_sources_and_pcm_implementation_pinned(self):
        hp.frozen_sources()
        cap.pinned(hp.ROOT / "purposeguard/holdout_pcm_worker.py", cap.PCM_WORKER_SHA)
        with self.assertRaises(ValueError):
            cap.pinned(hp.ROOT / "purposeguard/holdout_pcm_worker.py", "0" * 64)

    def test_capture_rejects_caller_selected_worker(self):
        with self.assertRaises(ValueError):
            cap.capture("other", "valid")

    def test_event_verifier_checks_real_operation_aliases_and_strict_sequence(self):
        rows = artificial("xml")["events"]
        cap.verify_events("xml", "raw-diagnostic", rows)
        for change in (dict(sequence=True), dict(op="file_write"), dict(result="failure"),
                       dict(run_id="different"), dict(elapsed_ns=-1), dict(resource_id="catalog")):
            with self.subTest(change=change), self.assertRaises(ValueError):
                cap.verify_events("xml", "raw-diagnostic", [dict(rows[0], **change), rows[1]])

    def test_projection_removes_raw_variant_metadata_and_time(self):
        inp = hp.project("xml", artificial("xml"), mask=False, effect="allow")
        serialized = hp.canonical(inp)
        for denied in (b"raw-diagnostic", b"forbidden_key", b"do-not-emit", b"fixed-linked-xml"):
            self.assertNotIn(denied, serialized)
        self.assertEqual([row["elapsed_ns"] for row in inp["events"]], [1, 2])
        self.assertEqual(inp["manifest"]["run_id"], "run-001")

    def test_partial_preserves_real_ids_and_visible_event_classes(self):
        for family, visible in (("xml", ["e2"]), ("pcm", ["e1", "e3"])):
            inp = hp.project(family, artificial(family), mask=True, effect="deny")
            self.assertEqual([e["event_id"] for e in inp["events"]], visible)
            self.assertEqual(inp["manifest"]["run_health"], "partial")
            self.assertTrue(inp["manifest"]["coverage_gaps"])
            self.assertEqual(set(inp["manifest"]["observed_event_classes"]), {e["op"] for e in inp["events"]})

    def test_actual_failed_health_cannot_be_masked_or_upgraded(self):
        obj = artificial("xml", "failed")
        self.assertEqual(hp.project("xml", obj, mask=False, effect="deny")["manifest"]["run_health"], "failed")
        with self.assertRaises(ValueError):
            hp.project("xml", obj, mask=True, effect="allow")

    def test_duplicate_or_missing_endpoints_rejected(self):
        row = dict(rule_id="read_route", verdict="inconclusive", evidence_kind="insufficient", event_ids=[])
        for items in ([row], [row, row]):
            with self.assertRaises(ValueError):
                hp.extract("xml", items)

    def test_private_writes_exclusive_and_content_addressed(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "a.json"
            digest = hp.write_once(p, {"x": 1})
            self.assertEqual(digest, sha256(b'{"x":1}').hexdigest())
            with self.assertRaises(OSError):
                hp.write_once(p, {"x": 2})
            self.assertEqual(p.read_bytes(), b'{"x":1}')

    def test_no_write_inside_checkout_or_to_existing_directory(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(hp, "capture") as mocked:
            with self.assertRaises(ValueError):
                hp.run(hp.ROOT / "unsafe-receipts")
            with self.assertRaises(FileExistsError):
                hp.run(tmp)
            mocked.assert_not_called()

    def test_failed_attempt_has_no_seal(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(hp, "capture", side_effect=ValueError("invalid")):
            dest = Path(tmp) / "private"
            with self.assertRaises(ValueError):
                hp.run(dest)
            self.assertEqual([p.name for p in dest.iterdir()], ["invalid.json"])
            self.assertEqual(json.loads((dest / "invalid.json").read_bytes())["failed_phase"], "capture.xml.valid")

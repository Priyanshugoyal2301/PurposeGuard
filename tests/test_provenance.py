import json
from pathlib import Path
import tempfile
import unittest

from purposeguard.benchmark import _reference_path, evaluate
from purposeguard.provenance import candidate_path
from purposeguard.replay import InputError, replay

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "fixtures" / "synthetic"
ROLES = {"input": "source", "output": "destination"}


def event(seq, op, resource, actor="fixture", result="success"):
    return dict(sequence=seq, event_id=f"e{seq}", op=op, resource_id=resource,
                actor_id=actor, result=result)


class ProvenanceTests(unittest.TestCase):
    def test_finds_first_ordered_same_actor_witness(self):
        events = [event(1, "file_read", "input"), event(2, "file_read", "input"),
                  event(3, "file_write", "output"), event(4, "file_write", "output")]
        self.assertEqual(candidate_path(events, ROLES, "source", "destination"), ("e1", "e3"))

    def test_does_not_join_unrelated_failed_or_reverse_events(self):
        scenarios = [
            [event(1, "file_read", "input"), event(2, "file_write", "output", "other")],
            [event(1, "file_write", "output"), event(2, "file_read", "input")],
            [event(1, "file_read", "input", result="failure"), event(2, "file_write", "output")],
            [event(1, "file_read", "input"), event(2, "file_write", "output", result="failure")],
        ]
        for events in scenarios:
            with self.subTest(events=events):
                self.assertIsNone(candidate_path(events, ROLES, "source", "destination"))

    def test_path_witness_remains_inferred_and_agrees_with_reference(self):
        contract = json.loads((FIXTURES / "contracts" / "export.json").read_text(encoding="utf-8"))
        rule = dict(id="path", source_role="fixture_input", destination_role="fixture_output",
                    effect="deny", required_evidence="possible_dependency")
        contract["path_rules"] = [rule]
        mpath = FIXTURES / "manifests" / "matched.json"
        tpath = FIXTURES / "traces" / "matched.jsonl"
        manifest = json.loads(mpath.read_text(encoding="utf-8"))
        events = [json.loads(line) for line in tpath.read_text(encoding="utf-8").splitlines()]
        with tempfile.TemporaryDirectory() as tmp:
            cpath, changed_manifest = Path(tmp) / "contract.json", Path(tmp) / "manifest.json"
            cpath.write_text(json.dumps(contract), encoding="utf-8")
            for health in ("complete", "partial", "failed"):
                with self.subTest(health=health):
                    gaps = [] if health == "complete" else ["synthetic gap"]
                    changed_manifest.write_text(json.dumps(dict(manifest, run_health=health, coverage_gaps=gaps)),
                                                encoding="utf-8")
                    report = replay(cpath, changed_manifest, tpath)
                    row = next(r for r in report["findings"] if r["rule_id"] == "path")
                    expect = _reference_path(events, manifest["resource_roles"], health, rule)
                    self.assertEqual(row["verdict"], expect)
                    if health != "failed":
                        self.assertEqual((row["evidence_kind"], row["event_ids"]),
                                         ("possible_dependency", ["e1", "e3"]))
                        self.assertIn("not establish", row["limitation"])

    def test_path_contract_requires_read_and_write_coverage(self):
        contract = json.loads((FIXTURES / "contracts" / "export.json").read_text(encoding="utf-8"))
        contract["direct_rules"] = []
        contract["expected_event_classes"] = ["file_read"]
        contract["path_rules"] = [dict(id="path", source_role="fixture_input",
                                       destination_role="fixture_output", effect="deny",
                                       required_evidence="possible_dependency")]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "contract.json"
            path.write_text(json.dumps(contract), encoding="utf-8")
            with self.assertRaisesRegex(InputError, "require both read and write"):
                replay(path, FIXTURES / "manifests" / "matched.json",
                       FIXTURES / "traces" / "matched.jsonl")

    def test_smoke_benchmark_does_not_claim_a_contextual_win(self):
        result = evaluate()
        self.assertEqual(result["counts"]["P"], result["counts"]["B2"])
        self.assertEqual(result["counts"]["P"]["correct"], 4)
        self.assertEqual(result["counts"]["B0"]["correct"], 3)
        self.assertEqual(result["counts"]["P"]["adjudicable"], 3)

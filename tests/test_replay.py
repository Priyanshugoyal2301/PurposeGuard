"""Exercise offline replay and output behavior on harmless synthetic inputs."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from purposeguard.replay import InputError, MAX_LINE, replay

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "fixtures" / "synthetic"


def paths(contract="preview", manifest="preview", trace="shared"):
    return (FIXTURES / "contracts" / f"{contract}.json",
            FIXTURES / "manifests" / f"{manifest}.json",
            FIXTURES / "traces" / f"{trace}.jsonl")


def findings(report):
    return {row["rule_id"]: row for row in report["findings"]}


class ReplayTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)

    def modified(self, path, edit):
        value = json.loads(path.read_text(encoding="utf-8"))
        edit(value)
        out = self.tmp / path.name
        out.write_text(json.dumps(value), encoding="utf-8")
        return out

    def test_replay_matches_direct_oracle(self):
        oracle = json.loads((ROOT / "benchmark" / "oracle" / "expected.json").read_text(encoding="utf-8"))
        for case in oracle.values():
            if "expected" not in case:
                continue
            with self.subTest(case=case["manifest"]):
                result = findings(replay(*paths(case["contract"], case["manifest"], case["trace"])))
                self.assertEqual({k: result[k]["verdict"] for k in case["expected"]}, case["expected"])

    def test_path_witness_is_possible_dependency_only(self):
        c, m, t = paths("export", "matched", "matched")
        changed = self.modified(c, lambda v: v["path_rules"].append(
            dict(id="path", source_role="fixture_input", destination_role="fixture_output",
                 effect="deny", required_evidence="possible_dependency")))
        row = findings(replay(changed, m, t))["path"]
        self.assertEqual((row["verdict"], row["evidence_kind"], row["event_ids"]),
                         ("violation", "possible_dependency", ["e1", "e3"]))

    def test_partial_keeps_violation_and_does_not_echo_manifest_text(self):
        c, m, t = paths()
        changed = self.modified(m, lambda v: v.update(run_health="partial", coverage_gaps=["synthetic-marker"]))
        report = replay(c, changed, t)
        rows = findings(report)
        self.assertEqual(rows["preview_no_output"]["verdict"], "violation")
        self.assertEqual(rows["preview_no_output"]["event_ids"], ["e2"])
        self.assertEqual(rows["read_input"]["verdict"], "inconclusive")
        self.assertNotIn("synthetic-marker", json.dumps(report))

    def test_complete_with_missing_class_or_bad_count_rejected(self):
        c, m, t = paths()
        for delta in (dict(observed_event_classes=["file_read"]), dict(event_count=1), dict(run_id="different")):
            with self.subTest(delta=delta):
                changed = self.modified(m, lambda v: v.update(delta))
                with self.assertRaises(InputError):
                    replay(c, changed, t)

    def test_bad_trace_shape_rejected(self):
        c, m, t = paths()
        events = [json.loads(line) for line in t.read_text(encoding="utf-8").splitlines()]
        bad = self.tmp / "bad.jsonl"
        for raw in (b'{"run_id":"a","run_id":"b"}\n', b" " * (MAX_LINE + 1)):
            bad.write_bytes(raw)
            with self.assertRaises(InputError):
                replay(c, m, bad)
        for delta in (dict(event_id="e1"), dict(sequence=1), dict(resource_id="unmapped")):
            with self.subTest(delta=delta):
                bad.write_text("\n".join(json.dumps(e) for e in (events[0], dict(events[1], **delta))),
                               encoding="utf-8")
                with self.assertRaises(InputError):
                    replay(c, m, bad)

    def test_conflicting_rules_rejected(self):
        c, m, t = paths()
        def conflict(value):
            value["direct_rules"].append(dict(value["direct_rules"][1], id="other", effect="allow"))
        with self.assertRaises(InputError):
            replay(self.modified(c, conflict), m, t)

    def test_cli_is_repeatable_and_never_overwrites(self):
        c, m, t = paths()
        cmd = [sys.executable, "-B", "-m", "purposeguard.replay", "--contract", str(c),
               "--manifest", str(m), "--trace", str(t)]
        def run(*extra):
            return subprocess.run(cmd + list(extra), cwd=ROOT, capture_output=True, timeout=15)
        first, second = run(), run()
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(first.stdout, second.stdout)
        output = self.tmp / "report.json"
        self.assertEqual(run("--out", str(output)).returncode, 0)
        self.assertNotEqual(run("--out", str(output)).returncode, 0)
        self.assertEqual(output.read_bytes(), first.stdout)

"""Same contract, independent recorded runs; compare evidence without equating events."""
from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from purposeguard import run_comparison
from purposeguard.__main__ import main

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "fixtures" / "synthetic"
LIMITATION = ("Compares recorded rule verdicts under identical contract bytes; "
              "not proof of security, source identity or equivalent coverage.")
CONFORMS = "conforms_on_observed_trace"


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n"


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def evidence(verdict, ids=(), kind="observed"):
    return {"verdict": verdict, "evidence_kind": kind, "event_ids": list(ids)}


class ComparisonTests(unittest.TestCase):
    def setUp(self):
        t = TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.tmp = Path(t.name)
        self.paths = {
            "contract": FIX / "contracts/preview.json",
            "prior-manifest": FIX / "manifests/preview.json",
            "prior-trace": FIX / "traces/shared.jsonl",
            "current-manifest": FIX / "manifests/failed.json",
            "current-trace": FIX / "traces/failed.jsonl",
        }

    def args(self):
        return [a for key, path in self.paths.items() for a in ("--" + key, str(path))]

    def call(self, args=None):
        output, errors = io.BytesIO(), io.StringIO()
        wrapped = io.TextIOWrapper(output, write_through=True, encoding="utf-8", newline="\n")
        with redirect_stdout(wrapped), redirect_stderr(errors):
            rc = main(["run-compare", *(self.args() if args is None else args)])
        return rc, output.getvalue(), errors.getvalue()

    def result(self):
        rc, out, err = self.call()
        self.assertEqual((rc, err), (0, ""))
        data = json.loads(out)
        self.assertEqual(out, canonical(data))
        return data

    def replacement(self, role, data):
        path = self.tmp / ("PRIVATE-" + role)
        path.write_bytes(data)
        self.paths[role] = path

    def assert_invalid(self, args=None):
        rc, out, err = self.call(args)
        self.assertEqual((rc, out), (2, b""))
        self.assertIn("run-compare", err)
        self.assertNotIn("PRIVATE", err)
        return err

    def test_actual_public_cli_exact_output_deterministic_and_run_scoped(self):
        args = [sys.executable, "-B", "-m", "purposeguard", "run-compare", *self.args()]
        def actual():
            p = subprocess.run(args, capture_output=True, cwd=ROOT, timeout=30)
            self.assertEqual((p.returncode, p.stderr), (0, b""))
            return p.stdout
        after = actual()
        self.assertEqual(after, actual())
        expected = {
            "comparison_version": "1.0", "scope": "same_contract_recorded_runs",
            "source_authenticated": False, "safety_certified": False,
            "cross_run_event_identity_established": False, "contract_sha256": sha(self.paths["contract"]),
            "limitation": LIMITATION, "verdict_changes": 1,
            "findings": [
                # The same event ID appears in BOTH runs, but not with the same result.
                {"rule_id": "preview_no_output", "prior": evidence("violation", ["e2"]),
                 "current": evidence(CONFORMS, ["e2"]), "verdict_changed": True},
                {"rule_id": "read_input", "prior": evidence(CONFORMS, ["e1"]),
                 "current": evidence(CONFORMS, ["e1"]), "verdict_changed": False},
            ],
        }
        for side in ("prior", "current"):
            expected[side] = {"run_health": "complete", "coverage_gap_count": 0,
                              "manifest_sha256": sha(self.paths[side + "-manifest"]),
                              "trace_sha256": sha(self.paths[side + "-trace"])}
        self.assertEqual(after, canonical(expected))

    def test_partial_and_failed_health_cannot_turn_into_conformance(self):
        self.paths["current-trace"] = FIX / "traces/partial.jsonl"
        m = json.loads((FIX / "manifests/partial.json").read_bytes())
        for health in ("partial", "failed"):
            with self.subTest(health=health):
                self.replacement("current-manifest", canonical(dict(m, run_health=health)))
                compared = self.result()
                self.assertEqual(compared["current"]["run_health"], health)
                self.assertEqual(compared["current"]["coverage_gap_count"], 2)
                self.assertEqual(compared["verdict_changes"], 2)
                self.assertTrue(all(f["current"] == evidence("inconclusive", kind="insufficient")
                                    for f in compared["findings"]))

    def test_partial_direct_violation_retains_its_own_witness(self):
        m = json.loads(self.paths["prior-manifest"].read_bytes())
        self.replacement("current-manifest", canonical(dict(m, run_health="partial", coverage_gaps=["PRIVATE"])))
        self.paths["current-trace"] = self.paths["prior-trace"]
        compared = self.result()
        self.assertNotIn(b"PRIVATE", canonical(compared))
        self.assertEqual(compared["current"]["coverage_gap_count"], 1)
        write, read = compared["findings"]
        self.assertEqual(write["current"], evidence("violation", ["e2"]))
        self.assertFalse(write["verdict_changed"])
        self.assertEqual(read["current"], evidence("inconclusive", kind="insufficient"))

    def test_possible_dependency_and_swapping_runs(self):
        contract = json.loads(self.paths["contract"].read_bytes())
        contract["path_rules"] = [{"id": "ordered", "source_role": "fixture_input",
                                   "destination_role": "fixture_output", "effect": "deny",
                                   "required_evidence": "possible_dependency"}]
        self.replacement("contract", canonical(contract))
        a = self.result()
        for role in ("manifest", "trace"):
            p, c = "prior-" + role, "current-" + role
            self.paths[p], self.paths[c] = self.paths[c], self.paths[p]
        b = self.result()
        self.assertEqual((a["prior"], a["current"]), (b["current"], b["prior"]))
        self.assertEqual(a["verdict_changes"], b["verdict_changes"])
        self.assertEqual(a["findings"][0]["prior"], evidence("violation", ["e1", "e2"], "possible_dependency"))
        self.assertEqual(a["findings"][0]["current"], evidence("inconclusive", kind="insufficient"))
        self.assertEqual([(f["rule_id"], f["prior"], f["current"], f["verdict_changed"]) for f in a["findings"]],
                         [(f["rule_id"], f["current"], f["prior"], f["verdict_changed"]) for f in b["findings"]])

    def test_unchanged_verdict_even_with_different_witness_ids_and_bytes(self):
        self.paths["current-manifest"] = self.paths["prior-manifest"]
        self.replacement("current-trace", self.paths["prior-trace"].read_bytes().replace(b'"e2"', b'"other"'))
        result = self.result()
        self.assertNotEqual(result["current"]["trace_sha256"], result["prior"]["trace_sha256"])
        self.assertEqual(result["verdict_changes"], 0)
        write = result["findings"][0]
        self.assertEqual((write["prior"]["event_ids"], write["current"]["event_ids"]), (["e2"], ["other"]))
        self.assertIs(write["verdict_changed"], False)

    def test_shared_snapshot_is_read_once_per_role_and_used_by_both_replays(self):
        for role, source in self.paths.copy().items():
            self.replacement(role, source.read_bytes())
        expected = self.result()
        reader, replay = run_comparison._read, run_comparison.replay
        calls, snaps = [], []
        def consume(path, cap):
            data = reader(path, cap)
            path.write_bytes(b"INVALID after snapshot")
            calls.append(path)
            return data
        def observe(contract, manifest, trace):
            snaps.append((contract, manifest, trace))
            return replay(contract, manifest, trace)
        with patch.object(run_comparison, "_read", consume), patch.object(run_comparison, "replay", observe):
            self.assertEqual(self.result(), expected)
        self.assertCountEqual(calls, list(self.paths.values()))
        self.assertEqual(len(snaps), 2)
        self.assertEqual(snaps[0][0], snaps[1][0])
        for group in snaps:
            for path in group:
                self.assertNotIn(path, self.paths.values())
                self.assertFalse(path.exists())

    def test_invalid_data_or_scope_yields_no_partial_output(self):
        ok = self.paths.copy()
        errors = []
        for role, raw in (("contract", b"{}"), ("prior-manifest", b'{"a":1,"a":2}'),
                          ("current-manifest", (FIX / "manifests/export.json").read_bytes()),
                          ("prior-trace", b"PRIVATE"), ("current-trace", b"PRIVATE"),
                          ("current-manifest", b" " * (256 * 1024 + 1))):
            with self.subTest(role=role):
                self.paths = ok.copy()
                self.replacement(role, raw)
                errors.append(self.assert_invalid())
        self.assertEqual(len(set(errors)), 1)

    def test_only_standalone_help_and_exact_nonrepeated_options(self):
        rc, out, err = self.call(["--help"])
        self.assertEqual((rc, err), (0, ""))
        self.assertIn(b"--prior-manifest", out)
        args = self.args()
        variants = [[], args + ["--help"], ["--help", "PRIVATE"], args + ["--out", "PRIVATE"]]
        for i in range(0, len(args), 2):
            variants += [args[:i] + args[i+2:], args + [args[i] + "=PRIVATE"]]
        for invalid in variants:
            with self.subTest(args=invalid):
                self.assert_invalid(invalid)

    def test_only_regular_direct_inputs_from_stable_directories(self):
        source = self.paths["current-trace"]
        bad_paths = [self.tmp / "PRIVATE-missing", self.tmp]
        if os.name == "posix":
            link = self.tmp / "PRIVATE-leaf"
            link.symlink_to(source)
            via = self.tmp / "PRIVATE-dir"
            via.symlink_to(source.parent, target_is_directory=True)
            fifo = self.tmp / "PRIVATE-fifo"
            os.mkfifo(fifo)
            bad_paths += [link, via / source.name, fifo]
        for path in bad_paths:
            with self.subTest(path=path):
                self.paths["current-trace"] = path
                self.assert_invalid()

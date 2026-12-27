"""Selected identity + recorded replay: public CLI contract on benign pinned inputs."""
from collections import Counter
from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha256
import io
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from purposeguard import assessment_record, identity_files
from purposeguard.__main__ import main


ROOT = Path(__file__).resolve().parents[1]
PIN = ROOT / "benchmark" / "identity-files-v1"
FIX = ROOT / "fixtures" / "synthetic"
CMD = "assessment-record"
FLAGS = dict.fromkeys(("source_authenticated", "safety_certified",
                       "runtime_binding_verified", "dependency_completeness_verified"), False)


def wire(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n"


def cli(command, args):
    output, errors = io.BytesIO(), io.StringIO()
    with io.TextIOWrapper(output, encoding="utf-8", write_through=True) as wrapped:
        with redirect_stdout(wrapped), redirect_stderr(errors):
            code = main([command, *args])
        return code, output.getvalue(), errors.getvalue()


def selectors(paths):
    return [part for name, path in paths.items() for part in ("--" + name, str(path))]


class AssessmentRecordTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.selected = {k: PIN / filename for k, filename in {
            "identity": "identity.json", "component": "component-v1.txt", "contract": "contract.json",
            "workflow": "workflow.txt", "evaluator": "evaluator.txt", "environment": "environment.txt"
        }.items()}
        self.deps = {"helper-a": PIN / "helper-a.txt", "helper-b": PIN / "helper-b.txt"}
        self.run = {"manifest": FIX / "manifests/preview.json", "trace": FIX / "traces/shared.jsonl"}

    def identity_args(self):
        return selectors(self.selected) + [
            part for k, p in self.deps.items() for part in ("--dependency", k, str(p))]

    def args(self):
        return self.identity_args() + selectors(self.run)

    def record(self):
        return cli(CMD, self.args())

    def expected(self, *, matches):
        code, raw, err = cli("identity-files", self.identity_args())
        self.assertEqual((code, err), (0 if matches else 1, ""))
        receipt = None
        if matches:
            code, data, err = cli("receipt", selectors({"contract": self.selected["contract"], **self.run}))
            self.assertEqual((code, err), (0, ""))
            receipt = json.loads(data)
        return {"assessment_record_version": "1.0", "scope": "selected_identity_and_recorded_replay",
                "status": "recorded_only" if matches else "identity_mismatch",
                "identity_file_check": json.loads(raw), "replay_receipt": receipt, **FLAGS}

    def private_file(self, name, data):
        p = self.tmp / ("PRIVATE-" + name)
        p.write_bytes(data)
        return p

    def rejected(self, args=None):
        code, body, error = cli(CMD, self.args() if args is None else args)
        self.assertEqual((code, body), (2, b""))
        self.assertTrue(error)
        self.assertNotIn("PRIVATE", error)
        self.assertNotIn(str(self.tmp), error)
        return error

    def test_public_cli_repeats_canonical_record_including_a_violation(self):
        expected = self.expected(matches=True)
        r = expected["replay_receipt"]
        self.assertEqual(r["verdict_counts"], {"violation": 1, "conforms_on_observed_trace": 1,
                                              "inconclusive": 0})
        self.assertEqual(r["run_health"], "complete")
        self.assertEqual(r["report_sha256"], "155cbbd629913a3fa2454c1afdb1a01ad1ba6ed45eeafed5343e082961e43aa6")
        inputs = {"contract": self.selected["contract"], **self.run}
        self.assertEqual(r["inputs_sha256"], {k: sha256(p.read_bytes()).hexdigest() for k, p in inputs.items()})
        for _ in range(2):
            proc = subprocess.run([sys.executable, "-B", "-m", "purposeguard", CMD, *self.args()],
                                  cwd=ROOT, capture_output=True, timeout=20)
            self.assertEqual((proc.returncode, proc.stdout, proc.stderr), (0, wire(expected), b""))
            self.deps = dict(reversed(list(self.deps.items())))

    def test_partial_and_failed_are_recorded_but_not_safe_verdicts(self):
        partial = json.loads((FIX / "manifests/partial.json").read_bytes())
        self.run["trace"] = FIX / "traces/partial.jsonl"
        for health in ("partial", "failed"):
            with self.subTest(health=health):
                self.run["manifest"] = self.private_file("health", wire(dict(partial, run_health=health)))
                expected = self.expected(matches=True)
                self.assertEqual(self.record(), (0, wire(expected), ""))
                r = expected["replay_receipt"]
                self.assertEqual((r["run_health"], r["verdict_counts"]),
                                 (health, {"violation": 0, "conforms_on_observed_trace": 0, "inconclusive": 2}))

    def test_identity_mismatch_skips_even_opening_replay_selections(self):
        self.run = {"manifest": self.private_file("bad-json", b"not JSON"), "trace": self.tmp / "PRIVATE-absent"}
        self.selected["component"] = PIN / "component-v2.txt"
        self.deps["helper-b"] = PIN / "helper-a.txt"
        expected = self.expected(matches=False)
        self.assertEqual(expected["identity_file_check"]["mismatched_fields"],
                         ["component.artifact_sha256", "dependencies.helper-b.artifact_sha256"])
        with patch.object(assessment_record, "_selection", wraps=assessment_record._selection) as selected, \
             patch.object(assessment_record, "replay", side_effect=AssertionError("unexpected replay")):
            self.assertEqual(self.record(), (1, wire(expected), ""))
        self.assertTrue(set(str(p) for p in self.run.values()).isdisjoint(c.args[0] for c in selected.call_args_list))

    def test_shared_snapshot_survives_caller_replacement_after_each_read(self):
        # Change the caller's copies immediately after each read. No replay or
        # hash check may reopen those original files later in this same call.
        paths = {}
        for role, source in {**{k: self.selected[k] for k in ("identity", "contract")}, **self.run}.items():
            p = self.private_file(role, source.read_bytes())
            paths[p] = role
            (self.run if role in self.run else self.selected)[role] = p
        expected = self.expected(matches=True)
        reads = Counter()
        read = assessment_record._read

        def read_then_replace(path, cap):
            data = read(path, cap)
            if path in paths:
                reads[paths[path]] += 1
                path.write_bytes(b"PRIVATE-invalid-replacement")
            return data

        with patch.object(assessment_record, "_read", read_then_replace), \
             patch.object(identity_files, "_read", read_then_replace):
            self.assertEqual(self.record(), (0, wire(expected), ""))
        self.assertEqual(dict(reads), {role: 1 for role in paths.values()})

    def test_identity_labels_cannot_disagree_even_when_all_selected_digests_match(self):
        original = self.selected["identity"].read_bytes()
        for section, field in (("contract", "id"), ("contract", "version"), ("workflow", "id")):
            with self.subTest(section=section, field=field):
                item = json.loads(original)
                item[section][field] = "other"
                self.selected["identity"] = self.private_file("identity", wire(item))
                self.assertEqual(cli("identity-files", self.identity_args())[0], 0)
                self.rejected()

    def test_matching_selected_bytes_do_not_validate_invalid_replay(self):
        for role in self.run:
            with self.subTest(role=role), patch.dict(self.run, {role: self.private_file(role, b"PRIVATE-invalid")}):
                self.rejected()
        self.run["manifest"] = FIX / "manifests/export.json"  # Valid document, wrong workflow.
        self.rejected()

    def test_malformed_identity_or_unusable_required_selection_fails_closed(self):
        self.selected["identity"] = self.private_file("identity", b'{"schema_version":"1.0","schema_version":"1.0"}')
        self.rejected()
        self.selected["identity"] = PIN / "identity.json"
        self.selected["component"] = PIN / "component-v2.txt"
        self.deps["helper-b"] = self.tmp / "PRIVATE-missing-dependency"
        self.rejected()  # An earlier digest mismatch cannot hide an unreadable selected artifact.

    def test_stdout_completion_requires_exact_count_and_flush(self):
        class Output:
            def __init__(self, mode):
                self.mode = mode
                self.writes = []
                self.flushes = 0

            def write(self, data):
                self.writes.append(data)
                if self.mode == "write":
                    raise OSError("PRIVATE write")
                return {"short": len(data) - 1, "long": len(data) + 1,
                        "negative": -1, "bool": True, "float": float(len(data)),
                        "none": None}.get(self.mode, len(data))

            def flush(self):
                self.flushes += 1
                if self.mode == "flush":
                    raise OSError("PRIVATE flush")

        for matches in (True, False):
            if not matches:
                self.selected["component"] = PIN / "component-v2.txt"
            expected = wire(self.expected(matches=matches))
            for mode in ("valid", "short", "long", "negative", "bool", "float",
                         "none", "write", "flush"):
                with self.subTest(matches=matches, mode=mode):
                    for invoke, message in (
                        (lambda: assessment_record.main(self.args()), "invalid assessment record request\n"),
                        (lambda: main([CMD, *self.args()]),
                         "PurposeGuard assessment-record did not complete. See 'assessment-record --help' for usage.\n"),
                    ):
                        output, errors = Output(mode), io.StringIO()
                        with patch.object(sys, "stdout", SimpleNamespace(buffer=output)), redirect_stderr(errors):
                            status = invoke()
                        self.assertEqual(output.writes, [expected])
                        self.assertEqual(output.flushes, int(mode in ("valid", "flush")))
                        self.assertEqual(status, int(not matches) if mode == "valid" else 2)
                        self.assertEqual(errors.getvalue(), "" if mode == "valid" else message)

    def test_duplicate_and_absent_options_and_wrong_dependency_sets_reject_without_paths(self):
        args = self.args()
        bad = [args + ["--out", "PRIVATE"], args + ["--help"],
               args + ["--dependency", "helper-a", "PRIVATE"],
               args + ["--dependency", "extra", "PRIVATE"], args + ["--dependency", "PRIVATE"]]
        i = args.index("--dependency")
        bad.append(args[:i] + args[i + 3:])
        for name in (*self.selected, *self.run):
            flag = "--" + name
            i = args.index(flag)
            bad.extend((args + [flag + "=PRIVATE"], args[:i] + args[i + 2:]))
        self.assertEqual(len({self.rejected(case) for case in bad}), 1)

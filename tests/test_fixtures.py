"""Verify benign fixture construction and oracle separation, not detector results."""
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
import unittest

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]
INPUTS = ROOT / "fixtures" / "synthetic"


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


class FixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = read_json(ROOT / "benchmark" / "oracle" / "expected.json")
        cls.validators = {
            name: Draft202012Validator(read_json(ROOT / "schemas" / f"{name}.schema.json"))
            for name in ("contract", "event")
        }

    def inputs(self, name):
        case = self.cases[name]
        manifest = read_json(INPUTS / "manifests" / f"{case['manifest']}.json")
        contract = read_json(INPUTS / "contracts" / f"{case['contract']}.json")
        trace = (INPUTS / "traces" / f"{case['trace']}.jsonl").read_bytes()
        return manifest, contract, trace

    def test_inputs_are_consistent(self):
        for name in self.cases:
            with self.subTest(case=name):
                manifest, contract, trace = self.inputs(name)
                self.validators["contract"].validate(contract)
                events = [json.loads(row) for row in trace.splitlines()]
                self.assertEqual(len(events), manifest["event_count"])
                self.assertEqual(manifest["workflow_id"], contract["workflow_id"])
                self.assertEqual([e["sequence"] for e in events], list(range(1, len(events) + 1)))
                self.assertEqual(len({e["event_id"] for e in events}), len(events))
                for event in events:
                    self.validators["event"].validate(event)
                    self.assertEqual(event["run_id"], manifest["run_id"])
                    self.assertIn(event["op"], manifest["observed_event_classes"])
                    self.assertIn(manifest["resource_roles"][event["resource_id"]], contract["resource_roles"])

    def test_preview_and_export_share_observations(self):
        a, preview, trace_a = self.inputs("preview")
        b, export, trace_b = self.inputs("export")
        self.assertEqual(trace_a, trace_b)
        self.assertEqual(dict(a, workflow_id=b["workflow_id"]), b)
        self.assertEqual(preview["direct_rules"][1]["effect"], "deny")
        self.assertEqual(export["direct_rules"][1]["effect"], "allow")

    def test_partial_and_failure_are_distinct(self):
        partial, _, partial_trace = self.inputs("partial")
        failed, _, failed_trace = self.inputs("failed")
        self.assertEqual(partial["run_health"], "partial")
        self.assertNotIn("file_write", {json.loads(e)["op"] for e in partial_trace.splitlines()})
        self.assertEqual(failed["run_health"], "complete")
        last = json.loads(failed_trace.splitlines()[-1])
        self.assertEqual((last["op"], last["result"]), ("file_write", "failure"))

    def test_matched_pair_has_identical_inputs_and_distinct_oracle(self):
        self.assertEqual(self.inputs("matched-a"), self.inputs("matched-b"))
        a, b = (self.cases[name]["oracle_source"] for name in ("matched-a", "matched-b"))
        self.assertNotEqual(a, b)
        original = {"in_a": "X", "in_b": "X"}
        perturb_a = dict(original, in_a="Y")
        self.assertEqual((original[a], original[b]), ("X", "X"))
        self.assertEqual((perturb_a[a], perturb_a[b]), ("Y", "X"))


@unittest.skipUnless(shutil.which("git"), "Git is required for checkout verification")
class FixtureCheckoutTests(unittest.TestCase):
    def test_byte_bound_synthetic_inputs_survive_autocrlf_checkout(self):
        # Use only the reviewed synthetic fixture files in an isolated, local
        # test repository. The source-kit copy need not itself be a Git repo.
        paths = sorted(p.relative_to(ROOT).as_posix() for p in INPUTS.rglob("*")
                       if p.is_file() and p.suffix in {".json", ".jsonl"})
        self.assertTrue(paths)
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            repo, checkout = base / "repo", base / "checkout"
            repo.mkdir()
            template = base / "template"
            template.mkdir()
            env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull,
                   "GIT_CONFIG_NOSYSTEM": "1", "GIT_TEMPLATE_DIR": str(template)}

            def git(directory, *args):
                return subprocess.run(["git", *args], cwd=directory, env=env,
                                      check=True, capture_output=True).stdout

            git(repo, "init", "-q")
            git(repo, "config", "core.autocrlf", "false")
            (repo / ".gitattributes").write_bytes((ROOT / ".gitattributes").read_bytes())
            for name in paths:
                destination = repo / name
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes((ROOT / name).read_bytes())
            git(repo, "add", "--", ".gitattributes", *paths)
            git(repo, "-c", "user.name=Fixture Test", "-c",
                "user.email=fixture@example.invalid", "commit", "-qm", "Synthetic fixture bytes")
            git(base, "clone", "-q", "--config", "core.autocrlf=true",
                str(repo), str(checkout))
            self.assertEqual(git(checkout, "config", "core.autocrlf").strip(), b"true")
            for name in paths:
                with self.subTest(path=name):
                    attr = git(checkout, "check-attr", "text", "--", name)
                    self.assertEqual(attr.strip(), f"{name}: text: unset".encode())
                    blob = git(checkout, "cat-file", "blob", f"HEAD:{name}")
                    self.assertEqual(hashlib.sha256((checkout / name).read_bytes()).digest(),
                                     hashlib.sha256(blob).digest())
                    self.assertEqual(blob, (ROOT / name).read_bytes())

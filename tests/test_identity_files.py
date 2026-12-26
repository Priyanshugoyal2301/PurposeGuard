"""Selected bytes, not installed identities: exercise the actual offline identity-files CLI."""
from collections import Counter
from contextlib import redirect_stdout, redirect_stderr
from copy import deepcopy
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

from purposeguard.__main__ import main


ROOT = Path(__file__).resolve().parents[1]
CMD = "identity-files"
FIELDS = {"component": "component.artifact_sha256", "contract": "contract.sha256",
          "workflow": "workflow.definition_sha256", "environment": "environment_sha256",
          "evaluator": "evaluator.build_sha256"}
MIB = 1024 * 1024


def digest(data):
    return hashlib.sha256(data).hexdigest()


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n"


class IdentityFilesTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.identity = self.tmp / "PRIVATE-manifest.json"
        self.files = {name: self.tmp / ("PRIVATE-" + name) for name in FIELDS}
        self.deps = {k: self.tmp / ("PRIVATE-" + k) for k in ("dep-b", "dep-a")}
        for i, p in enumerate([*self.files.values(), *self.deps.values()]):
            p.write_bytes(b"PRIVATE toy\x00\r\n" + bytes([i]))
        self.declared = self.make_manifest()
        self.save()

    def make_manifest(self):
        h = {k: digest(p.read_bytes()) for k, p in self.files.items()}
        return {"schema_version": "1.0", "component": {"name": "fixture", "version": "1",
                    "artifact_sha256": h["component"]}, "dependencies_complete": True,
                "dependencies": [{"name": k, "version": "1", "artifact_sha256": digest(p.read_bytes())}
                                 for k, p in self.deps.items()],
                "contract": {"id": "fixture", "version": "1", "sha256": h["contract"]},
                "workflow": {"id": "preview", "definition_sha256": h["workflow"]},
                "environment_sha256": h["environment"],
                "evaluator": {"version": "1", "build_sha256": h["evaluator"]}}

    def save(self):
        self.identity.write_bytes(canonical(self.declared))

    def selectors(self):
        return [part for k, path in {"identity": self.identity, **self.files}.items()
                for part in ("--" + k, str(path))]

    def args(self):
        return self.selectors() + [part for k, p in self.deps.items()
                                   for part in ("--dependency", k, str(p))]

    def call(self, args=None):
        output = io.BytesIO()
        errors = io.StringIO()
        wrapped = io.TextIOWrapper(output, encoding="utf-8", newline="\n", write_through=True)
        with redirect_stdout(wrapped), redirect_stderr(errors):
            rc = main([CMD, *(self.args() if args is None else args)])
        return rc, output.getvalue(), errors.getvalue()

    def expected(self, mismatches=()):
        return {"identity_file_check_version": "1.0", "scope": "selected_file_hashes_only",
                "status": "mismatch" if mismatches else "match",
                "identity_sha256": digest(self.identity.read_bytes()),
                "checked_fields": sorted([*FIELDS.values(),
                    *("dependencies." + k + ".artifact_sha256" for k in self.deps)]),
                "mismatched_fields": sorted(mismatches), "source_authenticated": False,
                "dependency_completeness_verified": False, "runtime_binding_verified": False,
                "safety_certified": False}

    def assert_result(self, changed=()):
        self.assertEqual(self.call(), (int(bool(changed)), canonical(self.expected(changed)), ""))

    def rejected(self, args=None):
        rc, out, err = self.call(args)
        self.assertEqual((rc, out), (2, b""))
        self.assertTrue(err)
        self.assertNotIn("PRIVATE", err)
        self.assertNotIn(str(self.tmp), err)
        return err

    def test_actual_process_match_then_same_version_changed_bytes(self):
        args = [sys.executable, "-B", "-m", "purposeguard", CMD, *self.args()]
        for changed in ((), ("component.artifact_sha256",)):
            if changed:
                self.files["component"].write_bytes(b"PRIVATE different bytes, unchanged declared version")
            result = subprocess.run(args, cwd=ROOT, capture_output=True, timeout=20)
            self.assertEqual((result.returncode, result.stdout, result.stderr),
                             (int(bool(changed)), canonical(self.expected(changed)), b""))

    def test_independent_all_fields_and_combined_sorted_mismatches(self):
        changed = []
        for name, p in [*self.files.items(), *self.deps.items()]:
            with self.subTest(name=name):
                field = FIELDS.get(name, "dependencies." + name + ".artifact_sha256")
                original = p.read_bytes()
                p.write_bytes(original + b"!")
                self.assert_result([field])
                p.write_bytes(original)
                changed.append(field)
        for p in [*self.files.values(), *self.deps.values()]:
            p.write_bytes(b"PRIVATE new value")
        self.assert_result(changed)

    def test_order_empty_closure_and_raw_identity_digest(self):
        self.assert_result()
        first = self.call()
        self.deps = dict(reversed(list(self.deps.items())))
        self.assertEqual(self.call(), first)
        self.identity.write_bytes(json.dumps(self.declared, indent=1).replace("\n", "\r\n").encode())
        self.assert_result()
        self.assertNotEqual(json.loads(first[1])["identity_sha256"],
                            json.loads(self.call()[1])["identity_sha256"])
        self.deps = {}
        self.declared["dependencies"] = []
        self.save()
        self.assert_result()

    def test_declared_closure_must_be_exact_and_complete_before_artifact_reads(self):
        from purposeguard import identity_files
        orig = identity_files._read
        dep_args = self.args()[len(self.selectors()):]
        variants = [[], dep_args[:3], [*dep_args, *dep_args[:3]], [*dep_args, "--dependency",
                    "PRIVATE", str(self.tmp / "PRIVATE-extra")]]
        for deps in variants:
            with self.subTest(deps=deps), patch.object(identity_files, "_read", wraps=orig) as reader:
                self.rejected([*self.selectors(), *deps])
                self.assertTrue(all(c.args[0] == self.identity for c in reader.call_args_list))

    def test_read_exactly_once_per_role_including_explicit_alias(self):
        from purposeguard import identity_files
        self.files["workflow"] = self.files["contract"]
        self.declared = self.make_manifest()
        self.save()
        with patch.object(identity_files, "_read", wraps=identity_files._read) as reader:
            self.assert_result()
        self.assertEqual(Counter(c.args[0] for c in reader.call_args_list),
                         Counter([self.identity, *self.files.values(), *self.deps.values()]))

    def test_malformed_identity_rejected_without_path_or_content(self):
        duplicate = deepcopy(self.declared)
        duplicate["dependencies"].append(duplicate["dependencies"][0].copy())
        for raw in (b"PRIVATE broken", b"\xff", b'{"schema_version":"1.0","schema_version":"1.0"}',
                    canonical({**self.declared, "PRIVATE-extra": True}),
                    canonical({**self.declared, "dependencies_complete": False}), canonical(duplicate)):
            with self.subTest(length=len(raw)):
                self.identity.write_bytes(raw)
                self.rejected()

    def test_help_only_and_singleton_options_fail_closed(self):
        rc, out, err = self.call(["--help"])
        self.assertEqual((rc, err), (0, ""))
        self.assertIn(b"--dependency", out)
        args = self.args()
        variants = [args + ["--help"], ["--help", "PRIVATE"], ["-h"], args + ["--out", "PRIVATE"],
                    args + ["--dependency", "PRIVATE"], args + ["PRIVATE"]]
        for i in range(0, len(self.selectors()), 2):
            variants.extend([args[:i] + args[i+2:], args + [args[i] + "=PRIVATE"]])
        self.assertEqual(len({self.rejected(v) for v in variants}), 1)

    def test_limit_32k_identity_exact_and_one_beyond(self):
        raw = self.identity.read_bytes()
        self.identity.write_bytes(raw + b" " * (32768 - len(raw)))
        self.assert_result()
        with self.identity.open("ab") as f:
            f.write(b" ")
        self.rejected()

    def test_per_role_and_total_byte_limits_including_aliases(self):
        self.deps = {}
        large, empty = self.files["component"], self.files["environment"]
        with large.open("wb") as f:
            f.truncate(16 * MIB)
        empty.write_bytes(b"")
        self.files = {k: large if k != "environment" else empty for k in FIELDS}
        self.declared = self.make_manifest()
        self.save()
        # Four explicit roles select the same 16-MiB file. All are separate reads.
        self.assert_result()
        empty.write_bytes(b"x")
        self.rejected()
        empty.write_bytes(b"")
        with large.open("ab") as f:
            f.write(b"x")
        self.rejected()

    def test_late_invalid_after_mismatch_and_indirect_inputs(self):
        self.files["component"].write_bytes(b"PRIVATE changed")
        source = self.deps["dep-b"]
        bad = [self.tmp / "PRIVATE-missing", self.tmp]
        if os.name == "posix":
            leaf = self.tmp / "PRIVATE-link"
            leaf.symlink_to(source)
            parent = self.tmp / "PRIVATE-link-dir"
            parent.symlink_to(self.tmp, target_is_directory=True)
            fifo = self.tmp / "PRIVATE-fifo"
            os.mkfifo(fifo)
            bad += [leaf, parent / source.name, fifo]
        for p in bad:
            with self.subTest(p=p):
                self.deps["dep-b"] = p
                self.rejected()

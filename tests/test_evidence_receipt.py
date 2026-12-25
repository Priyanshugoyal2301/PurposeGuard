"""Offline receipt boundaries; fixture input digests are computed from checkout bytes."""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from purposeguard import evidence_receipt as receipt


ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "fixtures" / "synthetic"
MATCH = b"receipt matches\n"


def canonical(value):
    return json.dumps(value, ensure_ascii=True, allow_nan=False, separators=(",", ":"),
                      sort_keys=True).encode("utf-8")


class ReceiptTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.paths = {}
        for key, source in (("contract", FIX / "contracts" / "preview.json"),
                            ("manifest", FIX / "manifests" / "preview.json"),
                            ("trace", FIX / "traces" / "shared.jsonl")):
            path = self.root / ("PRIVATE-" + key)
            shutil.copyfile(source, path)
            self.paths[key] = path

    def args(self):
        return [part for role, path in self.paths.items() for part in ("--" + role, str(path))]

    def call(self, *extra):
        data, errors = io.BytesIO(), io.StringIO()
        output = io.TextIOWrapper(data, encoding="utf-8", newline="\n", write_through=True)
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            rc = receipt.main(self.args() + list(map(str, extra)))
        return rc, data.getvalue(), errors.getvalue()

    def test_real_module_preview_and_check(self):
        args = [sys.executable, "-W", "error::DeprecationWarning", "-B", "-m",
                "purposeguard.evidence_receipt", *self.args()]
        def run(*suffix):
            return subprocess.run([*args, *map(str, suffix)], cwd=ROOT, capture_output=True,
                                  check=False, timeout=30)
        result = run()
        self.assertEqual((result.returncode, result.stderr), (0, b""))
        parsed = json.loads(result.stdout)
        self.assertEqual(result.stdout, canonical(parsed) + b"\n")
        self.assertEqual(parsed["report_sha256"],
                         "155cbbd629913a3fa2454c1afdb1a01ad1ba6ed45eeafed5343e082961e43aa6")
        self.assertEqual(parsed["inputs_sha256"], {key: hashlib.sha256(path.read_bytes()).hexdigest()
                                                   for key, path in self.paths.items()})
        self.assertEqual(parsed["verdict_counts"], {"conforms_on_observed_trace": 1,
                                                    "violation": 1, "inconclusive": 0})
        self.assertFalse(parsed["source_authenticated"])
        self.assertFalse(parsed["safety_certified"])
        saved = self.root / "reference"
        actual = run("--out", saved)
        self.assertEqual((actual.returncode, actual.stdout, actual.stderr), (0, b"", b""))
        self.assertEqual(saved.read_bytes(), result.stdout)
        checked = run("--check", saved)
        self.assertEqual((checked.returncode, checked.stdout.splitlines(), checked.stderr),
                         (0, [b"receipt matches"], b""))

    def test_rename_is_equal_but_whitespace_change_is_not(self):
        ref = self.root / "reference"
        self.assertEqual(self.call("--out", ref)[0], 0)
        trace = self.paths["trace"].rename(self.root / "renamed")
        self.paths["trace"] = trace
        self.assertEqual(self.call("--check", ref), (0, MATCH, ""))
        # Change representation only; the schema and replay verdicts remain the same.
        c = self.paths["contract"]
        c.write_bytes(c.read_bytes() + b" ")
        self.assertEqual(self.call("--check", ref), (1, b"", "receipt mismatch\n"))
        before, after = json.loads(ref.read_bytes()), json.loads(self.call()[1])
        self.assertEqual(before["report_sha256"], after["report_sha256"])
        self.assertNotEqual(before["inputs_sha256"]["contract"], after["inputs_sha256"]["contract"])

    def test_snapshot_is_the_replayed_data_and_cleans_on_failure(self):
        original = self.call()[1]
        original_replay = receipt.replay
        used = []
        def replace_original(*snapshots):
            used.append(snapshots[0].parent)
            self.assertEqual({p.parent for p in snapshots}, {used[-1]})
            self.assertFalse(set(snapshots) & set(self.paths.values()))
            self.paths["contract"].write_bytes(b"PRIVATE-invalid")
            return original_replay(*snapshots)
        with patch.object(receipt, "replay", replace_original):
            self.assertEqual(self.call(), (0, original, ""))
        self.assertFalse(used[0].exists())
        def fail(*snapshots):
            used.append(snapshots[0].parent)
            raise ValueError("PRIVATE-test")
        with patch.object(receipt, "replay", fail):
            self.assertEqual(self.call(), (2, b"", "invalid evidence receipt request\n"))
        self.assertFalse(used[-1].exists())

    def test_failed_and_partial_do_not_become_passes(self):
        for health in ("partial", "failed"):
            with self.subTest(health=health):
                m = json.loads((FIX / "manifests" / "partial.json").read_bytes())
                m["run_health"] = health
                self.paths["manifest"].write_bytes(canonical(m))
                self.paths["trace"].write_bytes((FIX / "traces" / "partial.jsonl").read_bytes())
                rc, body, _ = self.call()
                self.assertEqual(rc, 0)
                result = json.loads(body)
                self.assertEqual(result["run_health"], health)
                self.assertEqual(result["verdict_counts"], {"conforms_on_observed_trace": 0,
                                                            "violation": 0, "inconclusive": 2})

    def test_closed_schema_types_digest_and_reference_bound(self):
        ref = self.root / "prior"
        body = self.call()[1]
        parsed = json.loads(body)
        malformed = [
            b'{"scope":"x","scope":"y"}', b"\xff", b"NaN", b" " * (8192 + 1),
            canonical(dict(parsed, private_tag="PRIVATE")),
            canonical(dict(parsed, source_authenticated=0)),
            canonical(dict(parsed, report_sha256="X" * 64)),
            canonical(dict(parsed, verdict_counts=dict(parsed["verdict_counts"], violation=True))),
            canonical(dict(parsed, verdict_counts=dict(parsed["verdict_counts"], violation=1.0))),
            canonical(dict(parsed, verdict_counts=dict(parsed["verdict_counts"], violation=-1))),
            canonical(dict(parsed, verdict_counts=dict(parsed["verdict_counts"], violation=257))),
            body.replace(b'"scope":', b'"scope":"offline_replay_v1","scope":'),
        ]
        for idx, data in enumerate(malformed):
            with self.subTest(idx=idx):
                ref.write_bytes(data)
                self.assertEqual(self.call("--check", ref), (2, b"", "invalid evidence receipt request\n"))
        ref.write_bytes(json.dumps(parsed, indent=2).encode())
        self.assertEqual(self.call("--check", ref), (0, MATCH, ""))

    def test_no_overwrite_or_ambiguous_selection(self):
        used = self.root / "existing"
        used.write_bytes(b"PRIVATE-do-not-replace")
        for flags in (("--out", used), ("--out", self.paths["trace"]), ("--out", used, "--check", used),
                      ("--trace=PRIVATE",), ("--trace", "PRIVATE"), ("--cont", "PRIVATE"),
                      ("--check", used, "--check", used), ("PRIVATE",), ("--help",),
                      ("--out", "//PRIVATE/share/x"), ("--out", r"\\PRIVATE\share\x")):
            with self.subTest(flags=flags):
                self.assertEqual(self.call(*flags), (2, b"", "invalid evidence receipt request\n"))
        self.assertEqual(used.read_bytes(), b"PRIVATE-do-not-replace")

    def test_reserved_components_reject_before_open(self):
        for name in ("NUL", "nul .txt", "cOn", "CONIN$", "CONOUT$.txt", "AUX.txt",
                     "lpt¹", "COM².txt", "LPT9", "name.", "name ", "a*b", 'a"b'):
            with self.subTest(name=name):
                path = self.root / name
                self.assertEqual(self.call("--out", path), (2, b"", "invalid evidence receipt request\n"))
        # Prefix lookalikes and dot navigation are not DOS devices.
        for name in ("nullable", "CON11", "com10.txt", "a.b", ".", ".."):
            self.assertFalse(receipt._reserved_component(name))

    def test_large_invalid_input_does_not_create_output(self):
        path = self.paths["contract"]
        path.write_bytes(b" " * (receipt.MAX_DOC + 1))
        out = self.root / "unused"
        self.assertEqual(self.call("--out", out), (2, b"", "invalid evidence receipt request\n"))
        self.assertFalse(out.exists())

    def test_indirect_or_nonregular_file_is_not_opened(self):
        source = self.paths["trace"]
        actual_lstat = Path.lstat

        def rejected_at(path, mode, attrs):
            def pretend_lstat(candidate):
                if candidate == path:
                    return SimpleNamespace(st_mode=mode, st_file_attributes=attrs)
                return actual_lstat(candidate)
            with patch.object(Path, "lstat", pretend_lstat):
                self.assertEqual(self.call(), (2, b"", "invalid evidence receipt request\n"))

        # Exercise the decision boundaries on every platform, including Windows
        # reparse metadata, without requiring symlink creation rights or a FIFO.
        rejected_at(source, stat.S_IFLNK, 0)
        rejected_at(source, stat.S_IFIFO, 0)
        rejected_at(source, stat.S_IFREG, stat.FILE_ATTRIBUTE_REPARSE_POINT)
        rejected_at(self.root, stat.S_IFDIR, stat.FILE_ATTRIBUTE_REPARSE_POINT)

        if os.name == "posix":
            # POSIX additionally verifies real filesystem objects.
            new = self.root / "input-link"
            new.symlink_to(source)
            self.paths["trace"] = new
            self.assertEqual(self.call()[0], 2)
            fifo = self.root / "named-pipe"
            os.mkfifo(fifo)
            self.paths["trace"] = fifo
            self.assertEqual(self.call()[0], 2)
            moved = self.root / "indirect"
            moved.symlink_to(self.root, target_is_directory=True)
            self.paths["trace"] = moved / "PRIVATE-trace"
            self.assertEqual(self.call()[0], 2)


if __name__ == "__main__":
    unittest.main()

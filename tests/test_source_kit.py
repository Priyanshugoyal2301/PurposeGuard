"""Fixed benign temporary sources only; never package the real checkout in unit tests."""
from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
import os
import stat
from types import SimpleNamespace
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from purposeguard import source_kit as kit


class SourceKitInventoryTests(unittest.TestCase):
    def test_all_advertised_modules_in_literal_inventory(self):
        # Check only the reviewed list, not the workspace or undistributed files.
        from purposeguard.__main__ import COMMANDS

        names, _ = kit._inventory()
        required = {f"purposeguard/{module}.py" for module, _, _ in COMMANDS.values()}
        required.update(("tests/test_assessment_report.py", "checkpoints/PG-ASSESS-UI-0001.md"))
        self.assertTrue(required <= set(names), sorted(required - set(names)))


class SourceKitTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.root = self.base / "source"
        (self.root / "release").mkdir(parents=True)
        self.names = ["README.md", "release/source-kit-files.json"]
        self.listing = self.root / self.names[1]
        self.content = b"sample\r\n"
        (self.root / "README.md").write_bytes(self.content)
        self.listing.write_bytes((json.dumps(self.names) + "\n").encode())
        self.out = self.base / "source.zip"
        for attribute, value in (("_ROOT", self.root), ("_PIN", self.sha(self.listing.read_bytes()))):
            context = patch.object(kit, attribute, value)
            context.start()
            self.addCleanup(context.stop)

    @staticmethod
    def sha(data):
        return hashlib.sha256(data).hexdigest()

    def run_cli(self, *args):
        log, err = io.StringIO(), io.StringIO()
        with redirect_stdout(log), redirect_stderr(err):
            code = kit.main([str(x) for x in args])
        if code:
            self.assertEqual(log.getvalue(), "")
            self.assertNotIn(str(self.base), err.getvalue())
        else:
            self.assertEqual(err.getvalue(), "")
        return code

    def test_manifest_metadata_selectivity_and_repeatability(self):
        (self.root / ".env").write_bytes(b"toy marker not to include")
        self.assertEqual(self.run_cli("--out", self.out), 0)
        if os.name != "nt":
            self.assertEqual(self.out.stat().st_mode & 0o077, 0)
        with zipfile.ZipFile(self.out) as z:
            self.assertEqual(z.namelist(), self.names + ["MANIFEST.json"])
            for info in z.infolist():
                self.assertEqual((info.compress_type, info.date_time, info.external_attr >> 16),
                                 (zipfile.ZIP_STORED, (1980, 1, 1, 0, 0, 0), 0o100644))
            m = json.loads(z.read("MANIFEST.json"))
            self.assertEqual(m["files"], [{"path": n, "size": len(z.read(n)),
                                           "sha256": self.sha(z.read(n))} for n in self.names])
            self.assertFalse(any(m[k] for k in ("safety_certified", "source_authenticated",
                                                 "dependency_completeness_verified")))
        second = self.base / "second.zip"
        self.assertEqual(self.run_cli("--out", second), 0)
        self.assertEqual(self.out.read_bytes(), second.read_bytes())
        self.assertEqual(self.run_cli("--check", self.out), 0)

    def test_check_is_not_local_source_authentication(self):
        self.assertEqual(self.run_cli("--out", self.out), 0)
        (self.root / "README.md").unlink()
        self.listing.write_bytes(self.listing.read_bytes().replace(b"\n", b"\r\n"))
        self.assertEqual(self.run_cli("--check", self.out), 0)
        self.assertEqual(self.run_cli("--out", self.base / "other.zip"), 2)

    def test_reject_edited_inventory_before_creating_output(self):
        (self.root / "other.txt").write_text("toy")
        self.listing.write_text(json.dumps(["other.txt", self.names[1]]))
        self.assertEqual(self.run_cli("--out", self.out), 2)
        self.assertFalse(self.out.exists())

    def test_never_overwrites_existing_output(self):
        self.out.write_bytes(b"existing")
        self.assertEqual(self.run_cli("--out", self.out), 2)
        self.assertEqual(self.out.read_bytes(), b"existing")

    def test_failed_input_fdopen_or_fstat_closes_descriptor_and_retains_source(self):
        for point in ("fdopen", "fstat"):
            with self.subTest(point=point):
                seen = []

                def fail(fd, *args, **kwargs):
                    if point == "fdopen":
                        self.assertFalse(kwargs["closefd"])
                    seen.append(fd)
                    raise OSError("injected input failure")

                source = self.root / "README.md"
                with patch.object(kit.os, point, side_effect=fail):
                    with self.assertRaises(OSError):
                        kit._read(source, 4096)
                self.assertEqual(len(seen), 1)
                with self.assertRaises(OSError):
                    os.fstat(seen[0])
                self.assertEqual(source.read_bytes(), self.content)

    def test_failed_output_fstat_closes_descriptor_and_retains_unverified_file(self):
        seen = []

        def fail(fd):
            seen.append(fd)
            raise OSError("injected fstat failure")

        with patch.object(kit.os, "fstat", side_effect=fail):
            with self.assertRaises(OSError):
                kit._write_new(self.out, b"toy")
        self.assertEqual(len(seen), 1)
        with self.assertRaises(OSError):
            os.fstat(seen[0])
        self.assertEqual(self.out.read_bytes(), b"")

    def test_failed_fdopen_closes_descriptor_and_cleans_verified_file(self):
        seen = []

        def fail(fd, *args, **kwargs):
            self.assertFalse(kwargs["closefd"])
            seen.append(fd)
            raise OSError("injected fdopen failure")

        with patch.object(kit.os, "fdopen", side_effect=fail):
            with self.assertRaises(OSError):
                kit._write_new(self.out, b"toy")
        self.assertEqual(len(seen), 1)
        with self.assertRaises(OSError):
            os.fstat(seen[0])
        self.assertFalse(self.out.exists())

    def test_failed_fdopen_does_not_unlink_unverified_path(self):
        # Simulate the destination identity changing before failure cleanup.
        mock_identity = SimpleNamespace(st_mode=stat.S_IFREG, st_nlink=1,
                                        st_file_attributes=0, st_ino=0, st_dev=0)
        with patch.object(kit.os, "fdopen", side_effect=OSError("failure")), \
                patch.object(Path, "lstat", return_value=mock_identity):
            with self.assertRaises(OSError):
                kit._write_new(self.out, b"toy")
        self.assertEqual(self.out.read_bytes(), b"")

    def test_missing_source_and_size_limits_leave_no_output(self):
        source = self.root / "README.md"
        for attr, value in (("_MAX_MEMBER", 1), ("_MAX_PAYLOAD", 6), ("_MAX_ARCHIVE", 1)):
            with self.subTest(limit=attr), patch.object(kit, attr, value):
                self.assertEqual(self.run_cli("--out", self.out), 2)
                self.assertFalse(self.out.exists())
        source.unlink()
        self.assertEqual(self.run_cli("--out", self.out), 2)
        self.assertFalse(self.out.exists())

    def test_reject_noncanonical_and_damaged_zip(self):
        self.assertEqual(self.run_cli("--out", self.out), 0)
        original = self.out.read_bytes()
        for trial in (original[:-1], b"x"+original, original+b"x",
                      original.replace(self.content, b"x" * len(self.content), 1),
                      original.replace(b"README.md", b"../bad.md", 1)):
            self.out.write_bytes(trial)
            self.assertEqual(self.run_cli("--check", self.out), 2)

    def test_reject_missing_extra_reordered_and_false_manifest(self):
        self.assertEqual(self.run_cli("--out", self.out), 0)
        with zipfile.ZipFile(self.out) as z:
            items = [(n, z.read(n)) for n in z.namelist()]
        for records in (items[1:], items + [("extra", b"")], items[::-1],
                        items[:-1] + [(items[-1][0], b"{}")]):
            self.out.write_bytes(kit._wire(records))
            self.assertEqual(self.run_cli("--check", self.out), 2)

    def test_reject_wrong_format_and_options(self):
        for args in ((), ("--out",), ("--out", self.out, "--out", self.out),
                     ("--out", self.base / "a.txt"), ("--root", self.root),
                     ("--check", self.out), ("--out", self.root / ".." / "walk.zip")):
            self.assertEqual(self.run_cli(*args), 2)
        self.assertFalse(self.out.exists())

    def test_indirect_parent_and_source_links(self):
        # Always exercise the Windows-like reparse and nonregular validations,
        # including on systems where creating an actual symlink is disallowed.
        link = SimpleNamespace(st_mode=stat.S_IFDIR, st_nlink=1,
                               st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT)
        with patch.object(Path, "lstat", return_value=link):
            with self.assertRaises(ValueError):
                kit._path(str(self.out))
            with self.assertRaises(ValueError):
                kit._read(self.listing, 400)
        alias = self.base / "alias"
        try:
            alias.symlink_to(self.root, target_is_directory=True)
        except (OSError, NotImplementedError):
            return  # Portable reparse/nonregular checks above still ran.
        self.assertEqual(self.run_cli("--out", alias / "kit.zip"), 2)
        self.assertFalse((self.root / "kit.zip").exists())
        source = self.root / "README.md"
        source.unlink()
        source.symlink_to(self.listing)
        self.assertEqual(self.run_cli("--out", self.out), 2)
        self.assertFalse(self.out.exists())

    def test_no_source_hard_links(self):
        with patch.object(Path, "lstat", return_value=SimpleNamespace(
                st_mode=stat.S_IFREG, st_nlink=2, st_file_attributes=0)):
            with self.assertRaises(ValueError):
                kit._read(self.listing, 400)
        try:
            os.link(self.root / "README.md", self.base / "second-name")
        except (OSError, NotImplementedError):
            return  # Portable nlink check above still ran.
        self.assertEqual(self.run_cli("--out", self.out), 2)
        self.assertFalse(self.out.exists())

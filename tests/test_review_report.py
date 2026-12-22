from html.parser import HTMLParser
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from purposeguard.review_demo import review_demo
from purposeguard.review_report import render_review


class _Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags = []

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))


class ReviewReportTests(unittest.TestCase):
    def test_actual_preview_and_export_render_v1_evidence(self):
        for task, write, expected in (
            ("preview", "deny", "No output artifact was created."),
            ("export", "allow", "An artifact was created and checked"),
        ):
            with self.subTest(task=task):
                page = render_review(review_demo(task, "allow", write, reviewed=True))
                self.assertIn("Reviewed fixture completed", page)
                self.assertIn(expected, page)
                self.assertIn(f"intake.{task}", page)
                self.assertIn("Rule results", page)
                self.assertIn("Run coverage", page)
                self.assertIn("default-src 'none'", page)
                doc = _Page()
                doc.feed(page)
                self.assertEqual(sum(tag == "main" for tag, _ in doc.tags), 1)
                self.assertFalse(any(tag in ("script", "link", "iframe", "form") or "src" in attrs
                                     for tag, attrs in doc.tags))

    @patch("purposeguard.review_demo.run_trial")
    def test_incomplete_and_blocked_have_no_execution_or_replay(self, trial):
        for reviewed, expected in ((False, "Review incomplete"), (True, "Blocked by the demo gate")):
            page = render_review(review_demo("export", "allow", "deny", reviewed=reviewed))
            self.assertIn(expected, page)
            self.assertIn("Fixture not executed.", page)
            self.assertNotIn("Rule results", page)
        trial.assert_not_called()

    def test_checklist_text_is_escaped(self):
        result = review_demo("preview")
        result["intake"]["pending"] = ["<literal> & follow up"]
        page = render_review(result)
        self.assertIn("&lt;literal&gt; &amp; follow up", page)
        self.assertNotIn("<literal>", page)

    def test_cli_creates_new_file_but_never_overwrites(self):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "demo.html"
            command = [sys.executable, "-B", "-m", "purposeguard.review_report",
                       "--task", "preview", "--read", "allow", "--write", "deny", "--reviewed",
                       "--out", str(target)]
            run = subprocess.run(command, capture_output=True)
            self.assertEqual(run.returncode, 0, run.stderr)
            first = target.read_bytes()
            self.assertIn(b"Reviewed fixture completed", first)
            self.assertEqual(subprocess.run(command, capture_output=True).returncode, 2)
            self.assertEqual(target.read_bytes(), first)

from copy import deepcopy
from html.parser import HTMLParser
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from purposeguard.compare_dashboard import render_comparison
from purposeguard.metadata_benchmark import evaluate


class Tags(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags = []

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))


class ComparisonDashboardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = evaluate()

    def test_dom_distinguishes_actual_and_policy_only_and_keeps_evidence(self):
        page = render_comparison(self.report)
        for text in ("Actual preview", "Actual export: allow policy", "Policy-only replay: deny policy",
                     "no second export was executed", "Coverage: Complete", "PurposeGuard evidence event IDs",
                     "not proof that content transferred", "Both comparators gave the same results here"):
            self.assertIn(text, page)
        self.assertEqual(page.count("Recorded run: <code>image-export</code>"), 2)
        document = Tags()
        document.feed(page)
        self.assertEqual(sum(tag == "details" for tag, _ in document.tags), 6)
        self.assertFalse(any(tag in ("script", "link", "iframe", "form") for tag, _ in document.tags))
        self.assertTrue(all("src" not in attrs and attrs.get("href", "#").startswith("#")
                            for _, attrs in document.tags))

    def test_escapes_evidence_text_and_rejects_broken_pairing(self):
        data = deepcopy(self.report)
        data["cases"][-2]["evidence"][0] = ["<literal> & extra"]
        data["cases"][-1]["evidence"][0] = ["<literal> & extra"]
        html = render_comparison(data)
        self.assertIn("&lt;literal&gt; &amp; extra", html)
        self.assertNotIn("<literal>", html)
        data["cases"][-1]["run_id"] = "different"
        with self.assertRaises(ValueError):
            render_comparison(data)

    def test_cli_exclusive_output(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "test.html"
            command = [sys.executable, "-B", "-m", "purposeguard.compare_dashboard", "--out", str(output)]
            first = subprocess.run(command, capture_output=True)
            self.assertEqual(first.returncode, 0, first.stderr)
            data = output.read_bytes()
            self.assertIn(b"Why did the verdict change?", data)
            second = subprocess.run(command, capture_output=True)
            self.assertEqual(second.returncode, 2)
            self.assertEqual(output.read_bytes(), data)

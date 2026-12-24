from copy import deepcopy
from html.parser import HTMLParser
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from purposeguard.compare_dashboard import render_comparison, render_walkthrough
from purposeguard.evidence_walkthrough import build_walkthrough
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

class WalkthroughDashboardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.record = build_walkthrough()

    def test_one_execution_two_projections_and_separate_research(self):
        page = render_walkthrough(self.record)
        demo, research = page.split('<section class="research"', 1)
        self.assertEqual(demo.count("Replay only"), 2)
        self.assertNotIn("26/26", demo)
        self.assertIn("example contract allows", demo)
        first, deny, partial = demo.split('<article id="view-')[1:]
        for card, verdict, policy in ((first, "Conforms on this trace", "Allowed"),
                                      (deny, "Contract violation", "Forbidden"),
                                      (partial, "Inconclusive", "Allowed")):
            self.assertIn(f'class="result">{verdict}', card)
            self.assertIn(f'Declared write policy:</strong> {policy}', card)
        for card in (first, deny):
            self.assertIn('Supporting events: <a href="#obs-2"><code>e2</code>', card)
        self.assertIn("Supporting events: None", partial)
        self.assertNotIn('href="#obs-2"', partial)
        for text in ("Inconclusive is not a pass", "Opening this saved page runs nothing"):
            self.assertIn(text, demo)
        for text in ("26/26", "15 decisions", "11 abstentions", "2 families", "No detection advantage"):
            self.assertIn(text, research)

    def test_does_not_promote_untrusted_text_or_hidden_ids(self):
        data = deepcopy(self.record)
        sample = '<literal> & "unknown"'
        data["observations"][0]["resource_id"] = sample
        data["views"][0]["finding"]["limitation"] = sample
        data["views"][-1]["coverage_gaps"] = [sample]
        page = render_walkthrough(data)
        self.assertEqual(page.count("&lt;literal&gt; &amp; &quot;unknown&quot;"), 3)
        self.assertNotIn("<literal>", page)
        data["views"][-1]["finding"]["event_ids"] = ["e2"]
        with self.assertRaises(ValueError):
            render_walkthrough(data)
        data = deepcopy(self.record)
        data["views"][1]["visible_event_ids"].reverse()
        with self.assertRaises(ValueError):
            render_walkthrough(data)
        data = deepcopy(self.record)
        data["format_version"] = "future"
        with self.assertRaises(ValueError):
            render_walkthrough(data)

    def test_entrypoint_local_links_only_and_snapshot_matches(self):
        cmd = [sys.executable, "-B", "-m", "purposeguard", "compare", "--walkthrough"]
        run = subprocess.run(cmd, check=True, capture_output=True, text=True, encoding="utf-8")
        doc = Tags()
        doc.feed(run.stdout)
        self.assertFalse(any(tag in ("script", "iframe", "img", "link", "form", "object")
                             or "src" in attrs or any(a.startswith("on") for a in attrs)
                             for tag, attrs in doc.tags))
        ids = [attrs["id"] for _, attrs in doc.tags if "id" in attrs]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertTrue(all(attrs["href"].startswith("#") and attrs["href"][1:] in ids
                            for _, attrs in doc.tags if "href" in attrs))
        snapshot = Path(__file__).resolve().parents[1] / "demo/PurposeGuard-Comparison-Dashboard.html"
        self.assertEqual(run.stdout.removesuffix("\n"), snapshot.read_text(encoding="utf-8").removesuffix("\n"))

    def test_unexpected_argument_is_not_echoed(self):
        run = subprocess.run([sys.executable, "-B", "-m", "purposeguard.compare_dashboard",
                              "--walkthrough", "--input", "unrelated-example-file"],
                             capture_output=True, text=True)
        self.assertEqual(run.returncode, 2)
        self.assertEqual(run.stdout, "")
        self.assertNotIn("unrelated-example-file", run.stderr)

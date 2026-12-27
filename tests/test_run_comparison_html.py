"""Offline two-recording reviewer report: presentation parity, boundaries, and CLI."""
from argparse import Namespace
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from copy import deepcopy
from hashlib import sha256
from html.parser import HTMLParser
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from purposeguard.__main__ import main
from purposeguard import run_comparison
from purposeguard.run_comparison import _compare, _comparison_details
from purposeguard.run_comparison_html import render_html


ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "fixtures" / "synthetic"
CMD = "run-compare-report"


class Page(HTMLParser):
    def __init__(self, html):
        super().__init__()
        self.tags, self.words, self.cards = [], [], []
        self.card = self.panel = None
        self.feed(html)
        self.close()

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))
        if tag == "article":
            self.card = {"header": [], "panels": []}
            self.cards.append(self.card)
        elif tag == "h4" and self.card is not None:
            self.panel = []
            self.card["panels"].append(self.panel)

    def handle_endtag(self, tag):
        if tag == "article":
            self.card = self.panel = None

    def handle_data(self, text):
        self.words.append(text.strip())
        if self.card is not None and text.strip():
            (self.card["header"] if self.panel is None else self.panel).append(text.strip())

    def attrs(self, name):
        return [a for t, a in self.tags if t == name]


class ReviewTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.paths = {"contract": FIX / "contracts/preview.json",
                      "prior_manifest": FIX / "manifests/failed.json",
                      "prior_trace": FIX / "traces/failed.jsonl",
                      "current_manifest": FIX / "manifests/preview.json",
                      "current_trace": FIX / "traces/shared.jsonl"}

    def argv(self):
        return [x for key, p in self.paths.items() for x in ("--" + key.replace("_", "-"), str(p))]

    def result(self):
        return _compare(Namespace(**{k: str(v) for k, v in self.paths.items()}))

    def details(self):
        return _comparison_details(Namespace(**{k: str(v) for k, v in self.paths.items()}))

    def cli(self, args):
        raw, err = io.BytesIO(), io.StringIO()
        stream = io.TextIOWrapper(raw, encoding="utf-8", newline="\n", write_through=True)
        with redirect_stdout(stream), redirect_stderr(err):
            rc = main([CMD, *args])
        return rc, raw.getvalue(), err.getvalue()

    def replace(self, role, data):
        p = self.tmp / ("PRIVATE-" + role)
        p.write_bytes(data)
        self.paths[role] = p

    def reject(self, args):
        rc, out, err = self.cli(args)
        self.assertEqual((rc, out), (2, b""))
        self.assertTrue(err)
        self.assertNotIn("PRIVATE", err)
        return err

    def test_actual_command_file_and_stdout_match_pure_render(self):
        comparison, names = self.details()
        self.assertEqual(comparison, self.result())
        self.assertEqual(names, {"prior": [], "current": []})
        expected = render_html(comparison, missing_classes=names).encode()
        self.assertTrue(expected.endswith(b"\n"))
        output = self.tmp / "review.html"
        base = [sys.executable, "-B", "-m", "purposeguard", CMD, *self.argv()]
        for extra, stdout in (([], expected), (["--out", str(output)], b"")):
            p = subprocess.run(base + extra, capture_output=True, cwd=ROOT, timeout=30)
            self.assertEqual((p.returncode, p.stdout, p.stderr), (0, stdout, b""))
        self.assertEqual(output.read_bytes(), expected)
        self.reject([*self.argv(), "--out", str(output)])
        self.assertEqual(output.read_bytes(), expected)

    def test_legacy_pure_render_keeps_historical_demo_bytes(self):
        comparison, names = self.details()
        legacy = render_html(comparison)
        self.assertEqual(legacy, (ROOT / "demo/PurposeGuard-Recorded-Run-Comparison.html").read_text(encoding="utf-8"))
        self.assertNotIn("unobserved contract-required event classes", legacy)
        current = render_html(comparison, missing_classes=names)
        self.assertEqual(current.count("event classes: None reported"), 2)
        with self.assertRaises(ValueError):
            render_html(comparison, missing_classes={"prior": ["file_read"], "current": []})

    def set_coverage(self, side, health, observed):
        manifest = json.loads(self.paths[side + "_manifest"].read_bytes())
        manifest.update(run_health=health, observed_event_classes=observed, event_count=0,
                        coverage_gaps=[] if health == "complete" else ["PRIVATE gap text"])
        self.replace(side + "_manifest", json.dumps(manifest).encode())
        self.replace(side + "_trace", b"")

    def test_swapped_missing_class_names_same_counts_and_exact_json(self):
        self.set_coverage("prior", "partial", ["file_read"])
        self.set_coverage("current", "partial", ["file_write"])
        comparison, names = self.details()
        self.assertEqual(names, {"prior": ["file_write"], "current": ["file_read"]})
        self.assertEqual(comparison, self.result())
        self.assertEqual(comparison["verdict_changes"], 0)
        self.assertEqual(comparison["prior"]["coverage_gap_count"], 2)
        self.assertEqual(comparison["current"]["coverage_gap_count"], 2)
        self.assertTrue(all(f[side]["verdict"] == "inconclusive"
                            for f in comparison["findings"] for side in names))
        rc, out, err = self.cli(self.argv())
        html = render_html(comparison, missing_classes=names)
        self.assertEqual((rc, out, err), (0, html.encode(), ""))
        panels = html.split('<div class="box">')
        self.assertIn("event classes: <code>file_write</code>", panels[1])
        self.assertNotIn("<code>file_read</code>", panels[1])
        self.assertIn("event classes: <code>file_read</code>", panels[2].split("</section>")[0])
        self.assertNotIn("<code>file_write</code>", panels[2].split("</section>")[0])
        self.assertNotIn("PRIVATE", html)
        self.assertNotIn("unobserved contract-required", render_html(comparison))
        # The compact public v1 representation remains count-only, byte-for-byte.
        expected = json.dumps(comparison, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode() + b"\n"
        proc = subprocess.run([sys.executable, "-B", "-m", "purposeguard", "run-compare", *self.argv()],
                              capture_output=True, cwd=ROOT, timeout=30)
        self.assertEqual((proc.returncode, proc.stdout, proc.stderr), (0, expected, b""))
        self.assertNotIn(b"file_read", expected)
        self.assertNotIn(b"file_write", expected)

    def test_missing_classes_exact_shape_order_count_and_same_digest(self):
        self.set_coverage("prior", "partial", [])
        self.set_coverage("current", "failed", ["file_read", "file_write"])
        comparison, names = self.details()
        self.assertEqual(names, {"prior": ["file_read", "file_write"], "current": []})
        html = render_html(comparison, missing_classes=names)
        self.assertIn("event classes: <code>file_read</code>, <code>file_write</code>", html)
        self.assertIn("event classes: None reported", html)
        self.assertIn("Run health: <strong>Failed</strong>", html)
        self.assertEqual(comparison["current"]["coverage_gap_count"], 1)
        bad_prior = [["file_write", "file_read"], ["file_read", "file_read"],
                     ["<not-a-class>", "file_write"], ["file_read"], (),
                     ["file_read", True], ["file_read", []]]
        for details in ({}, [], True, {"prior": names["prior"]},
                        dict(names, extra=[]), dict(names, current=["file_read"]),
                        *(dict(names, prior=x) for x in bad_prior)):
            with self.subTest(details=details), self.assertRaises(ValueError):
                render_html(comparison, missing_classes=details)
        self.set_coverage("prior", "partial", ["file_read"])
        self.paths["current_manifest"] = self.paths["prior_manifest"]
        self.paths["current_trace"] = self.paths["prior_trace"]
        comparison, names = self.details()
        self.assertEqual(names, {"prior": ["file_write"], "current": ["file_write"]})
        self.assertTrue(render_html(comparison, missing_classes=names))
        with self.assertRaises(ValueError):
            render_html(comparison, missing_classes=dict(names, current=["file_read"]))

    def test_html_uses_single_snapshot_and_replay_per_side(self):
        self.set_coverage("prior", "partial", ["file_read"])
        self.set_coverage("current", "partial", ["file_write"])
        for role, source in self.paths.copy().items():
            self.replace(role, source.read_bytes())
        expected = self.cli(self.argv())
        reader, replay = run_comparison._read, run_comparison.replay
        calls, replays = [], []
        def consume(path, limit):
            data = reader(path, limit)
            path.write_bytes(b"PRIVATE changed after read")
            calls.append(path)
            return data
        def observe(contract, manifest, trace):
            replays.append((contract, manifest, trace))
            return replay(contract, manifest, trace)
        with patch.object(run_comparison, "_read", consume), patch.object(run_comparison, "replay", observe):
            self.assertEqual(self.cli(self.argv()), expected)
        self.assertCountEqual(calls, list(self.paths.values()))
        self.assertEqual(len(replays), 2)
        self.assertEqual(replays[0][0], replays[1][0])
        self.assertTrue(all(not path.exists() for group in replays for path in group))

    def test_scoped_witnesses_exact_digests_and_no_path_disclosure(self):
        self.replace("prior_trace", self.paths["prior_trace"].read_bytes().replace(b'"e2"', b'"prior.write"'))
        self.replace("current_trace", self.paths["current_trace"].read_bytes().replace(b'"e2"', b'"current.write"'))
        page = Page(render_html(self.result()))
        words = " ".join(page.words)
        for p in self.paths.values():
            self.assertIn(sha256(p.read_bytes()).hexdigest(), words)
        for token in ("preview_no_output", "read_input", "prior.write", "current.write",
                      "prior", "current", "violation", "conform", "changed"):
            self.assertIn(token, words.lower())
        self.assertNotIn("PRIVATE", words)
        self.assertNotIn("formatter", words)
        changed, same = page.cards
        self.assertEqual(changed["header"], ["preview_no_output", "Changed verdict"])
        self.assertEqual(same["header"], ["read_input", "Same verdict"])
        before, after = changed["panels"]
        self.assertIn("Prior recording", before)
        self.assertIn("Conforms on observed trace", before)
        self.assertIn("prior.write", before)
        self.assertNotIn("current.write", before)
        self.assertIn("Current recording", after)
        self.assertIn("Violation", after)
        self.assertIn("current.write", after)
        self.assertNotIn("prior.write", after)

    def test_changed_first_and_same_verdict_different_local_witnesses(self):
        c = json.loads(self.paths["contract"].read_bytes())
        c["direct_rules"][0]["id"] = "a-read"
        c["direct_rules"][1]["id"] = "z-write"
        self.replace("contract", json.dumps(c).encode())
        self.replace("current_trace", self.paths["current_trace"].read_bytes().replace(b'"e1"', b'"read.now"'))
        obj = self.result()
        self.assertEqual([r["rule_id"] for r in obj["findings"]], ["a-read", "z-write"])
        page = Page(render_html(obj))
        self.assertEqual([c["header"][0] for c in page.cards], ["z-write", "a-read"])
        unchanged = page.cards[1]
        self.assertIn("Same verdict", unchanged["header"])
        self.assertIn("e1", unchanged["panels"][0])
        self.assertIn("read.now", unchanged["panels"][1])

    def test_all_128_displayed_witnesses_remain_in_their_recording(self):
        first, template = [json.loads(line) for line in self.paths["current_trace"].read_bytes().splitlines()]
        ids = ["w." + str(i) for i in range(129)]
        events = [first] + [dict(template, event_id=eid, sequence=i + 2, elapsed_ns=i + 200)
                            for i, eid in enumerate(ids)]
        manifest = json.loads(self.paths["current_manifest"].read_bytes())
        self.replace("current_manifest", json.dumps(dict(manifest, event_count=len(events))).encode())
        self.replace("current_trace", ("".join(json.dumps(event) + "\n" for event in events)).encode())
        obj = self.result()
        self.assertEqual(obj["findings"][0]["current"]["event_ids"], ids[:128])
        page = Page(render_html(obj))
        before, after = page.cards[0]["panels"]
        self.assertEqual([x for x in after if x.startswith("w.")], ids[:128])
        self.assertFalse(any(x in ids for x in before))
        self.assertNotIn(ids[-1], after)
        self.assertIn("128", " ".join(page.words))

    def test_partial_and_failed_capture_not_conformance(self):
        self.paths["current_trace"] = FIX / "traces/partial.jsonl"
        m = json.loads((FIX / "manifests/partial.json").read_bytes())
        for health in ("partial", "failed"):
            with self.subTest(health=health):
                self.replace("current_manifest", json.dumps(dict(m, run_health=health,
                    coverage_gaps=["PRIVATE missing observations"])).encode())
                result = self.result()
                self.assertEqual(result["current"]["coverage_gap_count"], 2)
                self.assertTrue(all(f["current"]["verdict"] == "inconclusive" for f in result["findings"]))
                text = " ".join(Page(render_html(result)).words).lower()
                self.assertIn(health, text)
                self.assertIn("inconclusive", text)
                self.assertNotIn("private", text)

    def test_possible_dependency_does_not_become_a_transfer_claim(self):
        contract = json.loads(self.paths["contract"].read_bytes())
        contract["path_rules"] = [{"id": "ordered", "source_role": "fixture_input",
            "destination_role": "fixture_output", "effect": "deny", "required_evidence": "possible_dependency"}]
        self.replace("contract", json.dumps(contract).encode())
        page = Page(render_html(self.result()))
        text = " ".join(page.words).lower()
        self.assertIn("possible dependency", text)
        self.assertRegex(text, r"not.{0,60}(?:transfer|flow)")

    def test_static_page_has_offline_assets_and_accessible_internal_navigation(self):
        html = render_html(self.result())
        p = Page(html)
        self.assertEqual(len(p.attrs("h1")), 1)
        self.assertTrue(p.attrs("main"))
        self.assertTrue(p.attrs("nav"))
        self.assertTrue(any("device-width" in a.get("content","") for a in p.attrs("meta")))
        csp = [a["content"] for a in p.attrs("meta")
               if a.get("http-equiv", "").lower() == "content-security-policy"]
        self.assertEqual(len(csp), 1)
        self.assertIn("default-src 'none'", csp[0])
        self.assertIn(":focus", html)
        self.assertRegex(html, r"@media|minmax\(")
        attrs = [a for _, a in p.tags]
        ids = [a["id"] for a in attrs if "id" in a]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertTrue(p.attrs("a"))
        for a in p.attrs("a"):
            self.assertTrue(a["href"].startswith("#"))
            self.assertIn(a["href"][1:], ids)
        for a in attrs:
            self.assertFalse(any(k.startswith("on") for k in a))
            self.assertFalse({"src","srcset","action","formaction"} & a.keys())
            for ref in a.get("aria-labelledby","").split():
                self.assertIn(ref, ids)
        self.assertFalse({"script","link","iframe","form","object","embed"} & {t for t,_ in p.tags})

    def test_pure_renderer_does_not_touch_inputs_or_io(self):
        obj = self.result()
        before = deepcopy(obj)
        with ExitStack() as s:
            for api in ("builtins.open","io.open","os.open","socket.socket",
                        "subprocess.Popen","purposeguard.run_comparison.replay"):
                s.enter_context(patch(api, side_effect=AssertionError(api)))
            self.assertEqual(render_html(obj), render_html(obj))
        self.assertEqual(obj, before)

    def test_refuses_corrupted_report_and_wrong_evidence_authority(self):
        obj = self.result()
        mutations = [
            (("extra",), 1), (("comparison_version",), "other"),
            (("source_authenticated",), True), (("safety_certified",), 0),
            (("cross_run_event_identity_established",), True), (("contract_sha256",), "bad"),
            (("verdict_changes",), False), (("prior", "coverage_gap_count"), 2),
            (("prior", "run_health"), "failed"), (("findings", 0, "verdict_changed"), 1),
            (("findings", 0, "rule_id"), "<not-an-id>"),
            (("findings", 0, "current", "event_ids"), []),
            (("findings", 0, "current", "event_ids"), ["id"] * 2),
            (("findings", 0, "current", "event_ids"), ["id."+str(i) for i in range(129)]),
            (("findings", 0, "current", "evidence_kind"), "insufficient"),
            (("findings", 1, "rule_id"), obj["findings"][0]["rule_id"]),
        ]
        for path, value in mutations:
            with self.subTest(path=path, value=str(value)[:40]):
                record = deepcopy(obj)
                at = record
                for step in path[:-1]:
                    at = at[step]
                at[path[-1]] = value
                with self.assertRaises(ValueError):
                    render_html(record)

    def test_equal_manifest_digest_requires_identical_health_and_gap_count(self):
        # Same manifest bytes with differing valid traces can change a finding.
        self.paths["prior_manifest"] = self.paths["current_manifest"]
        self.replace("prior_trace", self.paths["current_trace"].read_bytes().replace(
            b'"file_write","resource_id":"out","result":"success"',
            b'"file_write","resource_id":"out","result":"failure"'))
        report = self.result()
        self.assertEqual(report["prior"]["manifest_sha256"], report["current"]["manifest_sha256"])
        self.assertNotEqual(report["prior"]["trace_sha256"], report["current"]["trace_sha256"])
        self.assertEqual(report["verdict_changes"], 1)
        self.assertTrue(render_html(report))
        # Force a manifest digest collision at the summary level alone. Other
        # fields retain valid, independent shapes and verdict counts.
        self.paths["current_trace"] = FIX / "traces/partial.jsonl"
        self.paths["current_manifest"] = FIX / "manifests/partial.json"
        report = self.result()
        self.assertTrue(render_html(report))
        report["current"]["manifest_sha256"] = report["prior"]["manifest_sha256"]
        with self.assertRaises(ValueError):
            render_html(report)

        # Two partial recordings can differ in the number of report gap entries.
        m = json.loads(self.paths["prior_manifest"].read_bytes())
        self.replace("prior_manifest", json.dumps(dict(m, run_health="partial",
            coverage_gaps=["fixture gap"])).encode())
        report = self.result()
        self.assertEqual((report["prior"]["coverage_gap_count"], report["current"]["coverage_gap_count"]), (1, 2))
        self.assertTrue(render_html(report))
        report["current"]["manifest_sha256"] = report["prior"]["manifest_sha256"]
        with self.assertRaises(ValueError):
            render_html(report)

    def test_equal_manifest_and_trace_digests_require_equal_displayed_rows(self):
        self.paths["prior_manifest"] = self.paths["current_manifest"]
        self.paths["prior_trace"] = self.paths["current_trace"]
        report = self.result()
        self.assertEqual(report["verdict_changes"], 0)
        self.assertTrue(render_html(report))
        changed_witness = deepcopy(report)
        changed_witness["findings"][0]["current"]["event_ids"] = ["another"]
        changed_label = deepcopy(report)
        row = changed_label["findings"][0]
        row["current"]["verdict"] = "conforms_on_observed_trace"
        row["verdict_changed"] = True
        changed_label["verdict_changes"] = 1
        for corrupt in (changed_witness, changed_label):
            with self.assertRaises(ValueError):
                render_html(corrupt)

    def test_partial_gap_count_bound_restricts_evidence_kind(self):
        contract = json.loads(self.paths["contract"].read_bytes())
        contract["path_rules"] = [{"id": "ordered", "source_role": "fixture_input",
            "destination_role": "fixture_output", "effect": "deny", "required_evidence": "possible_dependency"}]
        self.replace("contract", json.dumps(contract).encode())
        m = json.loads(self.paths["current_manifest"].read_bytes())
        m.update(run_health="partial", coverage_gaps=["fixture gap"])
        self.replace("current_manifest", json.dumps(m).encode())
        report = self.result()
        self.assertEqual(report["current"]["coverage_gap_count"], 1)
        self.assertEqual(report["findings"][0]["current"]["evidence_kind"], "possible_dependency")
        self.assertTrue(render_html(report))

        # With only write-class coverage, a recorded denial is possible, but a
        # two-operation path is not. Verify both positive and negative controls.
        write = self.paths["current_trace"].read_bytes().splitlines()[1] + b"\n"
        m.update(observed_event_classes=["file_write"], event_count=1)
        self.replace("current_manifest", json.dumps(m).encode())
        self.replace("current_trace", write)
        report = self.result()
        self.assertEqual(report["current"]["coverage_gap_count"], 2)
        self.assertEqual(report["findings"][1]["current"]["verdict"], "violation")
        self.assertTrue(render_html(report))
        corrupt = deepcopy(report)
        witness = corrupt["findings"][0]
        self.assertEqual(witness["rule_id"], "ordered")
        witness["current"] = dict(verdict="violation", evidence_kind="possible_dependency", event_ids=["e1", "e2"])
        witness["verdict_changed"] = True
        corrupt["verdict_changes"] += 1
        with self.assertRaises(ValueError):
            render_html(corrupt)

        # No declared classes observed: a partial run must have no witnesses.
        m.update(observed_event_classes=[], event_count=0)
        self.replace("current_manifest", json.dumps(m).encode())
        self.replace("current_trace", b"")
        report = self.result()
        self.assertEqual(report["current"]["coverage_gap_count"], 3)
        self.assertTrue(render_html(report))
        witness = report["findings"][1]
        self.assertEqual(witness["rule_id"], "preview_no_output")
        witness["current"] = dict(verdict="violation", evidence_kind="observed", event_ids=["e2"])
        self.assertTrue(witness["verdict_changed"])
        with self.assertRaises(ValueError):
            render_html(report)

    def test_cli_errors_are_redacted_and_do_not_create_output(self):
        dest = self.tmp / "PRIVATE-new.html"
        args = self.argv()
        invalid = [[], args + ["--help"], args + ["--bogus", "PRIVATE"],
                   args + ["--out", str(dest), "--out", str(dest)],
                   args + ["--out", str(self.tmp / "PRIVATE.txt")],
                   args + ["--out", str(self.tmp / ".." / "PRIVATE-unintended.html")]]
        for i in range(0, len(args), 2):
            invalid.extend([args[:i] + args[i+2:], args + [args[i] + "=PRIVATE"]])
        for args in invalid:
            self.reject(args)
        self.replace("current_trace", b"PRIVATE malformed trace")
        self.reject([*self.argv(), "--out", str(dest)])
        self.assertFalse(dest.exists())
        rc, out, err = self.cli(["--help"])
        self.assertEqual((rc, err), (0, ""))
        self.assertIn(b"--prior-manifest", out)

    def test_indirect_or_existing_output_never_replaces_user_file(self):
        prior = self.tmp / "existing.html"
        prior.write_bytes(b"existing")
        paths = [prior, self.tmp / "absent" / "report.html"]
        if os.name == "posix":
            link = self.tmp / "PRIVATE-link.html"
            link.symlink_to(prior)
            folder = self.tmp / "PRIVATE-dir"
            folder.symlink_to(self.tmp, target_is_directory=True)
            paths.extend((link, folder / "new.html"))
        for p in paths:
            self.reject([*self.argv(), "--out", str(p)])
        self.assertEqual(prior.read_bytes(), b"existing")
        self.assertFalse((self.tmp / "new.html").exists())

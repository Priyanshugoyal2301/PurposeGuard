"""Single-pass offline reviewer report on existing benign selected-file and replay fixtures."""
from argparse import Namespace
from collections import Counter
from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from hashlib import sha256
from html.parser import HTMLParser
import io
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from purposeguard import assessment_record, assessment_report, identity_files
from purposeguard.__main__ import main
from purposeguard.evidence_receipt import VERDICTS, _canonical, _digest
from purposeguard.replay import InputError


ROOT = Path(__file__).resolve().parents[1]
PIN = ROOT / "benchmark" / "identity-files-v1"
FIX = ROOT / "fixtures" / "synthetic"
COMMAND = "assessment-report"


class Page(HTMLParser):
    """Strict static structure/text checks, not a browser or screen-reader test."""
    def __init__(self, html):
        super().__init__(convert_charrefs=True)
        self.ids, self.hrefs, self.tags, self.words, self.csp = [], [], [], [], []
        self.feed(html)
        self.close()

    def handle_starttag(self, tag, attributes):
        self.tags.append(tag)
        attrs = dict(attributes)
        if "id" in attrs:
            self.ids.append(attrs["id"])
        if "href" in attrs:
            self.hrefs.append(attrs["href"])
        if attrs.get("http-equiv") == "Content-Security-Policy":
            self.csp.append(attrs["content"])
        if len(attrs) != len(attributes) or any(k.startswith("on") or k in ("src", "srcset", "action")
                                                for k in attrs):
            raise AssertionError("unexpected active attribute")

    def handle_data(self, text):
        if text.strip():
            self.words.append(text)

    def validate(self):
        assert self.tags.count("html") == self.tags.count("head") == self.tags.count("body") == 1
        assert self.tags.count("main") == self.tags.count("h1") == 1
        assert self.tags.count("style") == 1
        assert not set(self.tags) & {"script", "link", "iframe", "form", "object", "embed", "img"}
        assert len(self.ids) == len(set(self.ids))
        assert all(href.startswith("#") and href[1:] in self.ids for href in self.hrefs)
        assert self.csp == ["default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"]

    @property
    def text(self):
        return " ".join(self.words)


def _wire(value):
    return _canonical(value) + b"\n"


class AssessmentReportTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.roles = {role: PIN / name for role, name in {
            "identity": "identity.json", "component": "component-v1.txt", "contract": "contract.json",
            "workflow": "workflow.txt", "evaluator": "evaluator.txt", "environment": "environment.txt",
        }.items()}
        self.roles.update(manifest=FIX / "manifests/preview.json", trace=FIX / "traces/shared.jsonl")
        self.deps = {key: PIN / f"{key}.txt" for key in ("helper-a", "helper-b")}

    def private(self, name, data):
        path = self.tmp / ("PRIVATE-" + name)
        path.write_bytes(data)
        return path

    def selected(self):
        return Namespace(**{key: str(path) for key, path in self.roles.items()},
                         dependency=[(key, str(path)) for key, path in self.deps.items()])

    def args(self):
        return ([part for key, path in self.roles.items() for part in ("--" + key, str(path))]
                + [part for key, path in self.deps.items() for part in ("--dependency", key, str(path))])

    def cli(self, args=None, command=COMMAND):
        raw, err = io.BytesIO(), io.StringIO()
        stream = io.TextIOWrapper(raw, encoding="utf-8", newline="\n", write_through=True)
        with redirect_stdout(stream), redirect_stderr(err):
            rc = main([command, *(self.args() if args is None else args)])
        data = raw.getvalue()
        stream.detach()
        return rc, data, err.getvalue()

    def result(self):
        return assessment_record._assessment_details(self.selected())

    def page(self, data):
        html = data.decode() if type(data) is bytes else data
        page = Page(html)
        page.validate()
        self.assertIn("focus-visible", html)
        self.assertNotIn("PRIVATE-", html)
        self.assertNotIn(str(self.tmp), html)
        return page

    def rejected(self, args):
        status, out, error = self.cli(args)
        self.assertEqual((status, out), (2, b""))
        self.assertTrue(error)
        self.assertNotIn("PRIVATE", error)
        self.assertNotIn(str(self.tmp), error)
        return error

    def record_hashes(self, record):
        receipt = record["replay_receipt"]
        identity = (record["identity_file_check"]["identity_sha256"],)
        return identity if receipt is None else (*identity, *receipt["inputs_sha256"].values(), receipt["report_sha256"])

    def test_unified_real_cli_file_stdout_and_existing_json_parity(self):
        record, report = self.result()
        expected = assessment_report.render_html(record, report).encode()
        legacy = self.cli(command="assessment-record")
        self.assertEqual(legacy, (0, _wire(record), ""))
        self.assertEqual(sha256(legacy[1]).hexdigest(),
                         "3bd68a1b99d3570a2aa6096af4f6874a47f5e0f85151c3eac2ca3e9c6e7f09fb")
        self.assertEqual(record["replay_receipt"]["report_sha256"], _digest(_canonical(report)))
        output = self.tmp / "assessment.html"
        for extra, stdout in (([], expected), (["--out", str(output)], b"")):
            result = subprocess.run([sys.executable, "-B", "-m", "purposeguard", COMMAND,
                                     *self.args(), *extra], cwd=ROOT, capture_output=True, timeout=30)
            self.assertEqual((result.returncode, result.stdout, result.stderr), (0, stdout, b""))
        self.assertEqual(expected, output.read_bytes())
        self.rejected([*self.args(), "--out", str(output)])
        self.assertEqual(output.read_bytes(), expected)

    def test_frozen_legacy_partial_and_mismatch_record_bytes_unchanged(self):
        cases = (({"manifest": FIX / "manifests/partial.json", "trace": FIX / "traces/partial.jsonl"},
                  0, 1367, "df55a0a47d99dbaee4cd54032f9fdadfc5e8c0c6b4c53c10b1c475d25ba52b89"),
                 ({"component": PIN / "component-v2.txt", "manifest": self.tmp / "unavailable.json",
                   "trace": self.tmp / "unavailable.jsonl"},
                  1, 862, "ec28a90399ab4e28885aef2eecc75e208cabe790bd483f5fcc4874cb8bdf8b39"))
        for selections, expected_code, size, digest in cases:
            with self.subTest(code=expected_code), patch.dict(self.roles, selections):
                record, report = self.result()
                code, data, err = self.cli(command="assessment-record")
                self.assertEqual((code, data, err), (expected_code, _wire(record), ""))
                self.assertEqual((len(data), sha256(data).hexdigest()), (size, digest))
                rendered = self.cli()
                self.assertEqual(rendered, (expected_code, assessment_report.render_html(record, report).encode(), ""))
                self.page(rendered[1])

    def test_match_renders_identity_and_finding_evidence_exactly(self):
        record, report = self.result()
        status, data, err = self.cli()
        self.assertEqual((status, err), (0, ""))
        page = self.page(data)
        for digest in self.record_hashes(record):
            self.assertIn(digest, page.text)
        for field in record["identity_file_check"]["checked_fields"]:
            self.assertIn(field, page.text)
        for row in report["findings"]:
            for key in ("rule_id", "scope", "limitation"):
                self.assertIn(row[key], page.text)
            for event_id in row["event_ids"]:
                self.assertIn(event_id, page.text)
        for phrase in ("Violation: 1", "Conforms on observed trace: 1", "Inconclusive: 0",
                       "Recorded review only", "not an approval or safety verdict", "not anonymization"):
            self.assertIn(phrase, page.text)
        self.assertEqual(page.tags.count("article"), len(report["findings"]))
        self.assertEqual(set(page.ids), {"start", "identity", "coverage", "findings", "fingerprints"})

    def test_matching_one_replay_and_each_original_role_read_once_under_replacement(self):
        # Only temporary copies of the existing benign fixture bytes are changed.
        self.roles = {key: self.private(key, path.read_bytes()) for key, path in self.roles.items()}
        self.deps = {key: self.private(key, path.read_bytes()) for key, path in self.deps.items()}
        original = {*self.roles.values(), *self.deps.values()}
        expected = assessment_report.render_html(*self.result()).encode()
        reads = Counter()
        real_read = assessment_record._read

        def replaced_after_read(path, cap):
            contents = real_read(path, cap)
            if path in original:
                reads[path] += 1
                path.write_bytes(b"PRIVATE-replacement")
            return contents

        with patch.object(assessment_record, "_read", replaced_after_read), \
             patch.object(identity_files, "_read", replaced_after_read), \
             patch.object(assessment_record, "replay", wraps=assessment_record.replay) as replay:
            self.assertEqual(self.cli(), (0, expected, ""))
        self.assertEqual(replay.call_count, 1)
        self.assertEqual(dict(reads), dict.fromkeys(original, 1))

    def test_same_path_for_distinct_roles_is_per_role_not_an_atomic_snapshot(self):
        # One declared dependency is intentionally also selected for the other
        # dependency role. The existing identity comparison reports the mismatch.
        self.deps["helper-b"] = self.deps["helper-a"]
        path = self.deps["helper-a"]
        read = identity_files._read
        with patch.object(identity_files, "_read", wraps=read) as observed, \
             patch.object(assessment_record, "replay", side_effect=AssertionError("unexpected replay")):
            status, body, err = self.cli()
        self.assertEqual((status, err), (1, ""))
        self.assertEqual(sum(call.args[0] == path for call in observed.call_args_list), 2)
        self.assertIn("dependencies.helper-b.artifact_sha256", self.page(body).text)

    def test_mismatch_never_selects_replay_even_invalid_nonexistent_paths(self):
        self.roles.update(component=PIN / "component-v2.txt",
                          manifest=self.private("malformed-manifest", b"PRIVATE nonsense"),
                          trace=self.tmp / "PRIVATE-absent")
        self.deps["helper-b"] = self.deps["helper-a"]
        with patch.object(assessment_record, "_selection", wraps=assessment_record._selection) as checked, \
             patch.object(assessment_record, "replay", side_effect=AssertionError("unexpected replay")):
            code, raw, err = self.cli()
            output = self.tmp / "mismatch.html"
            self.assertEqual(self.cli([*self.args(), "--out", str(output)]), (1, b"", ""))
        self.assertEqual((code, err), (1, ""))
        self.assertTrue({str(self.roles["manifest"]), str(self.roles["trace"])}.isdisjoint(
            call.args[0] for call in checked.call_args_list))
        self.assertEqual(raw, output.read_bytes())
        page = self.page(raw)
        self.assertIn("Identity mismatch — reassessment required", page.text)
        self.assertIn("Manifest and trace selections were not inspected for replay. No rule findings are available.", page.text)
        self.assertIn("component.artifact_sha256", page.text)
        self.assertIn("dependencies.helper-b.artifact_sha256", page.text)
        self.assertNotIn("Canonical replay report", page.text)
        self.assertNotIn("Recorded run and coverage", page.text)
        self.assertNotIn("read_input", page.text)
        self.assertNotIn("preview_no_output", page.text)
        self.assertEqual(page.tags.count("article"), 0)
        self.assertEqual(set(page.ids), {"start", "identity", "fingerprints"})
        legacy = self.cli(command="assessment-record")
        self.assertEqual(legacy[0], 1)
        self.assertIsNone(json.loads(legacy[1])["replay_receipt"])

    def test_mismatch_with_output_failure_is_not_successful_mismatch_disposition(self):
        self.roles["component"] = PIN / "component-v2.txt"
        self.roles["manifest"] = self.tmp / "PRIVATE-missing"
        self.roles["trace"] = self.tmp / "PRIVATE-absent"
        output = self.tmp / "existing.html"
        output.write_bytes(b"keep")
        with patch.object(assessment_record, "replay", side_effect=AssertionError("unexpected replay")):
            self.rejected([*self.args(), "--out", str(output)])
            with patch.object(assessment_report, "_write_new", side_effect=OSError("PRIVATE failure")):
                self.rejected([*self.args(), "--out", str(self.tmp / "new.html")])
        self.assertEqual(output.read_bytes(), b"keep")

    def test_partial_failed_and_observed_partial_denial_preserve_real_semantics(self):
        partial = json.loads((FIX / "manifests/partial.json").read_bytes())
        self.roles["trace"] = FIX / "traces/partial.jsonl"
        for health, label in (("partial", "Partial capture"), ("failed", "Failed recording")):
            with self.subTest(health=health):
                self.roles["manifest"] = self.private("health", _wire(dict(partial, run_health=health)))
                result = self.result()
                code, data, error = self.cli()
                self.assertEqual((code, data, error), (0, assessment_report.render_html(*result).encode(), ""))
                text = self.page(data).text
                self.assertIn(label, text)
                self.assertIn("Inconclusive: 2", text)
                self.assertIn("Violation: 0", text)
                self.assertIn("Unobserved event class: file_write.", text)
        manifest = json.loads((FIX / "manifests/preview.json").read_bytes())
        observed_write = (FIX / "traces/shared.jsonl").read_bytes().splitlines()[1] + b"\n"
        manifest.update(run_health="partial", coverage_gaps=["file_read"],
                        observed_event_classes=["file_write"], event_count=1)
        self.roles["manifest"] = self.private("partial-deny", _wire(manifest))
        self.roles["trace"] = self.private("partial-deny-trace", observed_write)
        status, data, error = self.cli()
        self.assertEqual((status, error), (0, ""))
        text = self.page(data).text
        self.assertIn("Violation: 1", text)
        self.assertIn("Inconclusive: 1", text)
        self.assertIn("Unobserved event class: file_read.", text)

    def test_existing_benign_matched_trace_possible_pair_not_proven_transfer(self):
        contract = json.loads(self.roles["contract"].read_bytes())
        contract["path_rules"] = [dict(id="path", source_role="fixture_input",
                                       destination_role="fixture_output", effect="deny",
                                       required_evidence="possible_dependency")]
        self.roles["contract"] = self.private("contract", _wire(contract))
        identity = json.loads(self.roles["identity"].read_bytes())
        identity["contract"]["sha256"] = sha256(self.roles["contract"].read_bytes()).hexdigest()
        self.roles["identity"] = self.private("identity", _wire(identity))
        manifest = json.loads((FIX / "manifests/matched.json").read_bytes())
        manifest["workflow_id"] = "preview"
        self.roles["manifest"] = self.private("manifest", _wire(manifest))
        self.roles["trace"] = FIX / "traces/matched.jsonl"
        record, report = self.result()
        path = next(f for f in report["findings"] if f["rule_id"] == "path")
        self.assertEqual((path["evidence_kind"], path["event_ids"]), ("possible_dependency", ["e1", "e3"]))
        code, body, err = self.cli()
        self.assertEqual((code, body, err), (0, assessment_report.render_html(record, report).encode(), ""))
        self.assertIn("Same-actor ordered observations do not establish actual content transfer.", self.page(body).text)

    def test_invalid_cli_selectors_no_output_and_redacted(self):
        args = self.args()
        dest = self.tmp / "PRIVATE-report.html"
        trials = [args + ["--unknown", "PRIVATE"], args + ["--help"], ["--help", "PRIVATE"],
                  args + ["PRIVATE-surplus"],
                  args + ["--dependency", "helper-a", "PRIVATE"], args + ["--dependency", "extra", "PRIVATE"],
                  args + ["--dependency", "PRIVATE"]]
        for role in self.roles:
            flag = "--" + role
            i = args.index(flag)
            trials.extend((args + [flag + "=PRIVATE"], args[:i] + args[i+2:]))
        for case in trials:
            with self.subTest(index=trials.index(case)):
                self.rejected([*case, "--out", str(dest)])
                self.assertFalse(dest.exists())
        not_html = self.tmp / "PRIVATE-report.txt"
        self.rejected([*args, "--out", str(not_html)])
        self.assertFalse(not_html.exists())
        self.rejected([*args, "--out", str(dest), "--out", str(self.tmp / "other.html")])
        self.assertFalse(dest.exists())
        self.assertFalse((self.tmp / "other.html").exists())
        code, help_text, err = self.cli(["--help"])
        self.assertEqual((code, err), (0, ""))
        self.assertIn(b"assessment-report", help_text)
        for role in ("identity", "manifest", "trace"):
            with self.subTest(role=role), patch.dict(self.roles, {role: self.private(role, b"PRIVATE-invalid")}):
                self.rejected([*self.args(), "--out", str(dest)])
                self.assertFalse(dest.exists())

    def test_contradictory_identity_labels_and_unusable_dependency_fail(self):
        doc = json.loads(self.roles["identity"].read_bytes())
        doc["contract"]["id"] = "different"
        self.roles["identity"] = self.private("identity-label", _wire(doc))
        target = self.tmp / "new.html"
        self.rejected([*self.args(), "--out", str(target)])
        self.assertFalse(target.exists())
        self.roles["identity"] = PIN / "identity.json"
        self.roles["component"] = PIN / "component-v2.txt"
        self.deps["helper-b"] = self.tmp / "PRIVATE-missing-dependency"
        self.rejected([*self.args(), "--out", str(target)])
        self.assertFalse(target.exists())

    def test_renderer_rejects_invalid_record_identity_receipt_even_with_valid_report(self):
        record, report = self.result()
        changes = [
            lambda x: x.update(extra="PRIVATE"),
            lambda x: x.pop("scope"),
            lambda x: x.update(status=[]),
            lambda x: x.update(status="identity_mismatch"),
            lambda x: x.update(source_authenticated=0),
            lambda x: x.update(dependency_completeness_verified=True),
            lambda x: x.update(runtime_binding_verified="false"),
            lambda x: x.update(safety_certified=True),
            lambda x: x.update(replay_receipt=None),
            lambda x: x["identity_file_check"].update(identity_sha256="x"*64),
            lambda x: x["identity_file_check"].update(status="mismatch"),
            lambda x: x["identity_file_check"].update(safety_certified=0),
            lambda x: x["identity_file_check"].update(checked_fields=[]),
            lambda x: x["identity_file_check"].update(checked_fields=list(reversed(x["identity_file_check"]["checked_fields"]))),
            lambda x: x["identity_file_check"]["checked_fields"].append("dependencies.helper-a.artifact_sha256"),
            lambda x: x["identity_file_check"]["checked_fields"].remove("contract.sha256"),
            lambda x: x["identity_file_check"]["checked_fields"].append("PRIVATE/path"),
            lambda x: x["identity_file_check"].update(mismatched_fields=["component.artifact_sha256"]),
            lambda x: x["replay_receipt"].update(source_authenticated=False, safety_certified=0),
            lambda x: x["replay_receipt"].update(report_sha256="0"*64),
            lambda x: x["replay_receipt"].update(run_health="failed"),
            lambda x: x["replay_receipt"]["inputs_sha256"].pop("trace"),
            lambda x: x["replay_receipt"]["inputs_sha256"].update(trace="z"*64),
            lambda x: x["replay_receipt"]["verdict_counts"].update(violation=True),
            lambda x: x["replay_receipt"]["verdict_counts"].update(violation=0),
        ]
        for index, change in enumerate(changes):
            with self.subTest(index=index):
                bad = deepcopy(record)
                change(bad)
                with self.assertRaises(InputError):
                    assessment_report.render_html(bad, report)
        with self.assertRaises(InputError):
            assessment_report.render_html(record, None)
        self.roles["component"] = PIN / "component-v2.txt"
        mismatch, none = self.result()
        self.assertIsNone(none)
        with self.assertRaises(InputError):
            assessment_report.render_html(mismatch, report)
        for fields in (["unknown"], [], ["component.artifact_sha256"] * 2):
            bad = deepcopy(mismatch)
            bad["identity_file_check"]["mismatched_fields"] = fields
            with self.assertRaises(InputError):
                assessment_report.render_html(bad, None)

    @staticmethod
    def repair_receipt(record, report):
        # Keep the digest/summary consistent deliberately so semantic checks are
        # independently exercised by malformed pure report objects.
        receipt = record["replay_receipt"]
        receipt["report_sha256"] = _digest(_canonical(report))
        receipt["run_health"] = report["run_health"]
        receipt["verdict_counts"] = dict.fromkeys(VERDICTS, 0)
        for row in report["findings"]:
            if row["verdict"] in VERDICTS:
                receipt["verdict_counts"][row["verdict"]] += 1

    def test_semantic_report_mutations_rejected_even_with_fresh_matching_digest(self):
        record, report = self.result()
        changes = [
            lambda r: r.update(extra="PRIVATE"),
            lambda r: r.update(schema_version=1),
            lambda r: r.update(contract_version="01.0.0"),
            lambda r: r.update(run_id="PRIVATE/path"),
            lambda r: r.update(coverage_gaps=["Manifest declares incomplete observation coverage."]),
            lambda r: r["findings"].reverse(),
            lambda r: r["findings"].append(deepcopy(r["findings"][-1])),
            lambda r: r["findings"][0].update(event_ids=[]),
            lambda r: r["findings"][0].update(event_ids=["e2", "e2"]),
            lambda r: r["findings"][0].update(event_ids=["<script>"]),
            lambda r: r["findings"][0].update(evidence_kind="insufficient"),
            lambda r: r["findings"][0].update(evidence_kind="possible_dependency", event_ids=["e1", "e2"]),
            lambda r: r["findings"][0].update(scope="PRIVATE arbitrary scope"),
            lambda r: r["findings"][0].update(limitation="PRIVATE arbitrary limitation"),
            lambda r: r["findings"][0].update(limitation=r["findings"][0]["limitation"] + assessment_report._CAPPED),
            lambda r: r["findings"][0].update(scope="Declared possible dependency.",
                                               evidence_kind="possible_dependency", event_ids=["e2"]),
            lambda r: r.update(run_health="failed", coverage_gaps=[assessment_report._GAP]),
            lambda r: r.update(run_health="partial", coverage_gaps=[assessment_report._GAP]),
            lambda r: r["findings"][0].update(verdict="inconclusive"),
        ]
        for index, change in enumerate(changes):
            with self.subTest(index=index):
                bad, updated = deepcopy(report), deepcopy(record)
                change(bad)
                self.repair_receipt(updated, bad)
                with self.assertRaises(InputError):
                    assessment_report.render_html(updated, bad)
        # A supported partial denial cannot concern a class declared missing.
        bad, updated = deepcopy(report), deepcopy(record)
        bad.update(run_health="partial", coverage_gaps=[assessment_report._GAP, "Unobserved event class: file_write."])
        row = next(f for f in bad["findings"] if f["rule_id"] == "read_input")
        row.update(verdict="inconclusive", evidence_kind="insufficient", event_ids=[],
                   limitation=assessment_report._DIRECT_LIMITS["inconclusive"])
        self.repair_receipt(updated, bad)
        with self.assertRaises(InputError):
            assessment_report.render_html(updated, bad)

    def test_cross_finding_witness_consistency_allows_compatible_reuse(self):
        record, report = self.result()
        original = deepcopy(report["findings"])
        read = next(f for f in original if f["rule_id"] == "read_input")
        write = next(f for f in original if f["rule_id"] == "preview_no_output")
        shared_read = dict(read, rule_id="read_input_failure")
        path = dict(rule_id="path", verdict="violation", evidence_kind="possible_dependency",
                    event_ids=[read["event_ids"][0], write["event_ids"][0]], scope="Declared possible dependency.",
                    limitation="Same-actor ordered observations do not establish actual content transfer.")
        another_path = dict(path, rule_id="path.other", event_ids=[read["event_ids"][0], "other.write"])
        valid = sorted(original + [shared_read, path, another_path], key=lambda f: f["rule_id"])
        report["findings"] = valid
        self.repair_receipt(record, report)
        self.assertEqual(assessment_report.render_html(record, report).count("<article>"), 5)
        # Do not accept a freshly rehashed report that claims contradictory
        # visible roles or operations for one underlying event. Path witness
        # role is not shown, so only ordered read/write roles can be checked.
        mutations = [
            dict(shared_read, scope="Direct rule for file_read on role other."),
            dict(shared_read, scope="Direct rule for file_write on role fixture_input."),
            dict(path, event_ids=list(reversed(path["event_ids"]))),
            dict(another_path, event_ids=["new.read", read["event_ids"][0]]),
            dict(another_path, event_ids=[write["event_ids"][0], "new.write"]),
            dict(another_path, event_ids=["other.write", "extra.write"]),
        ]
        # Last case deliberately conflicts with a different path's write ID.
        other = dict(path, rule_id="path.extra", event_ids=["extra.read", "other.write"])
        for index, replacement in enumerate(mutations):
            with self.subTest(index=index):
                bad, updated = deepcopy(report), deepcopy(record)
                bad["findings"] = sorted([f if f["rule_id"] != replacement["rule_id"] else replacement
                                          for f in valid] + ([other] if index == 5 else []),
                                         key=lambda f: f["rule_id"])
                self.repair_receipt(updated, bad)
                with self.assertRaises(InputError):
                    assessment_report.render_html(updated, bad)

    def test_each_rule_kind_cap_including_inconclusive(self):
        record, report = self.result()
        for is_direct in (False, True):
            for conclusive in (False, True):
                rows = []
                for index in range(129):
                    group = index//2
                    if is_direct:
                        operation = "file_read" if group < 32 else "file_write"
                        verdict = "conforms_on_observed_trace" if conclusive else "inconclusive"
                        row = dict(verdict=verdict, evidence_kind="observed" if conclusive else "insufficient",
                                   event_ids=[f"event.{group:02d}"] if conclusive else [],
                                   scope=f"Direct rule for {operation} on role role.{group:02d}.",
                                   limitation=assessment_report._DIRECT_LIMITS[verdict])
                    elif conclusive:
                        row = dict(verdict="violation", evidence_kind="possible_dependency",
                                   event_ids=[f"read.{index//32}", f"write.{index%32}"],
                                   scope="Declared possible dependency.",
                                   limitation="Same-actor ordered observations do not establish actual content transfer.")
                    else:
                        row = dict(verdict="inconclusive", evidence_kind="insufficient", event_ids=[], scope="Path rule.",
                                   limitation="Insufficient observations for this possible dependency rule.")
                    rows.append(dict(row, rule_id=f"rule.{index:03d}"))
                with self.subTest(is_direct=is_direct, conclusive=conclusive):
                    report["findings"] = rows[:128]
                    self.repair_receipt(record, report)
                    self.assertEqual(assessment_report.render_html(record, report).count("<article>"), 128)
                    report["findings"] = rows
                    self.repair_receipt(record, report)
                    with self.assertRaises(InputError):
                        assessment_report.render_html(record, report)

    def test_bounded_report_and_capped_witnesses(self):
        record, report = self.result()
        row = report["findings"][0]
        ids = [f"witness.{i:03d}." + "z"*84 for i in range(128)]
        self.assertTrue(all(len(eid) == 96 for eid in ids))
        row.update(event_ids=ids, limitation=row["limitation"] + assessment_report._CAPPED)
        self.repair_receipt(record, report)
        page = self.page(assessment_report.render_html(record, report))
        self.assertIn("Only the first supporting event IDs are shown.", page.text)
        self.assertEqual([word for word in page.words if word in ids], ids)
        row["event_ids"].append("extra")
        self.repair_receipt(record, report)
        with self.assertRaises(InputError):
            assessment_report.render_html(record, report)
        row["event_ids"].pop()
        # Maximum renderer input shape: 128 direct and 128 path rows.
        # Distinct event IDs belong to 64 operation/role groups, with two
        # compatible conforming result-specific direct rules per group and
        # shared endpoints across different possible paths. Pure supplied data.
        direct_rows, by_operation = [], {"file_read": [], "file_write": []}
        for group in range(64):
            op = "file_read" if group < 32 else "file_write"
            witnesses = [f"w{group:02d}.{index:03d}." + "z"*88 for index in range(128)]
            self.assertTrue(all(len(event) == 96 for event in witnesses))
            by_operation[op].append(witnesses[0])
            for result in range(2):
                direct_rows.append(dict(row, rule_id=f"direct.{group:02d}.{result}",
                                        scope=f"Direct rule for {op} on role role.{group:02d}.",
                                        verdict="conforms_on_observed_trace", event_ids=witnesses,
                                        limitation=assessment_report._DIRECT_LIMITS["conforms_on_observed_trace"]
                                        + assessment_report._CAPPED))
        path_rows = [dict(rule_id=f"path.{index:03d}", verdict="violation", evidence_kind="possible_dependency",
                          event_ids=[by_operation["file_read"][index//32], by_operation["file_write"][index%32]],
                          scope="Declared possible dependency.",
                          limitation="Same-actor ordered observations do not establish actual content transfer.")
                     for index in range(128)]
        report["findings"] = direct_rows + path_rows
        self.repair_receipt(record, report)
        html = assessment_report.render_html(record, report)
        self.assertLessEqual(len(html.encode()), assessment_report._MAX_HTML)
        self.assertEqual(html.count("<article>"), 256)
        report["findings"].append(dict(path_rows[-1], rule_id="path.999"))
        self.repair_receipt(record, report)
        with self.assertRaises(InputError):
            assessment_report.render_html(record, report)

    def test_stdout_short_or_failed_emission_cannot_claim_completion(self):
        pair = self.result()
        class Broken:
            def __init__(self, mode):
                self.mode = mode
            def write(self, data):
                if self.mode == "exception":
                    raise OSError("PRIVATE write")
                if self.mode == "bool":
                    return True
                return len(data) if self.mode == "flush" else len(data) - 1
            def flush(self):
                if self.mode == "flush":
                    raise OSError("PRIVATE flush")
        for mode in ("short", "exception", "bool", "flush"):
            with self.subTest(mode=mode), patch.object(assessment_report, "_assessment_details", return_value=pair):
                err = io.StringIO()
                with patch.object(sys, "stdout", SimpleNamespace(buffer=Broken(mode))), redirect_stderr(err):
                    self.assertEqual(assessment_report.main(self.args()), 2)
                self.assertEqual(err.getvalue(), "invalid assessment report request\n")


if __name__ == "__main__":
    unittest.main()

"""Run the fixed local PurposeGuard release verification; no release approval implied."""

import argparse
from html.parser import HTMLParser
import json
import os
import re
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
MAX_OUTPUT = 2 * 1024 * 1024
TIMEOUT = 180
UNIT_SUITE_TIMEOUT = 600
UNIT_SUITE_ARGS = ("unittest", "discover", "-s", "tests", "-v")
FD_LINUX_PARENT_TESTS = {
    "test_parent_fixture_verification_and_scratch_cleanup": "Linux file identity and mode",
    "test_bad_child_timeout_and_parse_failures_leave_no_scratch": "Linux parent",
}
IDENTITY = "benchmark/identity-v1/"


def _invoke(args, scratch):
    # Bound the parser read; the fixed trusted commands have no arbitrary output inputs.
    env = {key: os.environ[key] for key in ("SystemRoot", "WINDIR", "HOME", "USERPROFILE")
           if key in os.environ}
    env.update(TEMP=scratch, TMP=scratch, TMPDIR=scratch)
    # Full Windows discovery can exceed the fixed smoke-check deadline.
    timeout = UNIT_SUITE_TIMEOUT if args == UNIT_SUITE_ARGS else TIMEOUT
    with tempfile.TemporaryFile(dir=scratch) as capture:
        child = subprocess.run([sys.executable, "-E", "-B", "-m", *args],
                               cwd=ROOT, env=env, stdin=subprocess.DEVNULL,
                               stdout=capture, stderr=subprocess.STDOUT, timeout=timeout)
        capture.seek(0)
        data = capture.read(MAX_OUTPUT + 1)
    if len(data) > MAX_OUTPUT:
        raise ValueError("verification output limit")
    return child.returncode, data.decode("utf-8")


def _replay(result):
    return (result["run_health"] == "complete"
            and {f["rule_id"]: f["verdict"] for f in result["findings"]} == {
                "read_input": "conforms_on_observed_trace", "preview_no_output": "violation"
            })


def _grouped(result):
    labels = {"conforms_on_observed_trace", "violation", "inconclusive"}
    cases = result["cases"]
    if (not isinstance(cases, list) or len(cases) != 4
            or not all(isinstance(row, dict) and isinstance(row.get("case"), str) and all(
                isinstance(row.get(key), list) and len(row[key]) == 2
                and all(isinstance(value, str) and value in labels for value in row[key])
                for key in ("P", "B2", "expected")
            ) for row in cases)):
        return False
    return (result["endpoints"] == ["write_authorization", "possible_dependency"]
            and len({r["case"] for r in cases}) == 4
            and {r["case"] for r in cases if r["expected"][0] != r["expected"][1]}
            == {"manifest.separate", "report.prepare"}
            and all(row["P"] == row["B2"] == row["expected"] for row in cases))


def _metadata(result):
    rows = result["cases"]
    return (result["exact_byte_dependency_scored"] is False
            and result["endpoints"] == ["output_write_authorization", "possible_dependency"]
            and len(rows) == 6 and {row["family"] for row in rows} == {"archive", "image"}
            and all(row["P"] == row["B2"] == row["expected"] for row in rows))


def _observer(result, mode):
    expected = {
        "read-write": (["input", "output"], [("file_read", "success"), ("file_write", "success")]),
        "missing": (["missing"], [("open", "failure"), ("file_read", "not_performed")]),
        "open-only": (["input"], [("open", "success"), ("file_read", "not_performed")]),
    }[mode]
    return (result["mode"] == mode and result["fixture_check_passed"] is True
            and result["audit_truncated"] is False and result["audit_coverage"] == "alias_attempts_only"
            and result["audit_open_attempts"] ==
            [{"event": "open_attempt", "alias": alias} for alias in expected[0]]
            and [(item["operation"], item["result"]) for item in result["explicit_wrapper_outcomes"]] == expected[1])


class _Dashboard(HTMLParser):
    def __init__(self):
        super().__init__()
        self.details = 0
        self.ids = set()
        self.bad = False

    def handle_starttag(self, tag, attrs):
        self.details += tag == "details"
        self.ids.update(value for name, value in attrs if name == "id")
        allowed_asset = all(
            name not in ("src", "srcset", "action") and not name.startswith("on")
            and (name != "href" or (value is not None and value.startswith("#")))
            for name, value in attrs
        )
        if not allowed_asset or tag in ("script", "link", "iframe", "form", "object", "embed"):
            self.bad = True


def _dashboard(text):
    parser = _Dashboard()
    parser.feed(text)
    parser.close()
    return (not parser.bad and parser.details == 6 and "default-src 'none'" in text
            and all(label in text for label in ("Actual preview", "Actual export: allow policy",
                                                "Policy-only replay: deny policy")))


def _walkthrough_snapshot(text):
    # Exercise the public command and compare its full output with the shipped page.
    # Only a transport newline (print / Windows text streams) is incidental.
    expected = (ROOT / "demo" / "PurposeGuard-Comparison-Dashboard.html").read_text(encoding="utf-8")
    actual = text.replace("\r\n", "\n").removesuffix("\n")
    if actual != expected.removesuffix("\n"):
        return False
    parser = _Dashboard()
    parser.feed(actual)
    parser.close()
    sections = {"observed", "view-recorded_export", "view-deny_same_trace", "view-missing_write", "research"}
    return not parser.bad and sections <= parser.ids and "default-src 'none'" in actual


def _guided(result, writes):
    report = result["report"]
    expected = {"read_input": "conforms_on_observed_trace",
                "write_output": "conforms_on_observed_trace" if writes else "inconclusive"}
    return (result["status"] == "completed" and result["execution_attempted"] is True
            and result["fixture_check_passed"] is True and result["output_created_in_private_temp"] is writes
            and report["run_health"] == "complete"
            and [(event["op"], event["result"]) for event in result["observations"]]
            == [("file_read", "success")] + ([("file_write", "success")] if writes else [])
            and {finding["rule_id"]: finding["verdict"] for finding in report["findings"]} == expected)


def _guided_report(text, completed):
    parser = _Dashboard()
    parser.feed(text)
    parser.close()
    common = not parser.bad and "default-src 'none'" in text
    if completed:
        return common and "Reviewed fixture completed" in text and "Rule results" in text
    return common and "Blocked by the demo gate" in text and "Fixture not executed" in text and "Rule results" not in text


def _unit_suite(text):
    # Verbose discovery exposes which tests actually ran; a skip count alone
    # could silently substitute an unexpected skip for a platform-only one.
    lines = text.strip().splitlines()
    linux = sys.platform == "linux"
    summary = "OK" if linux else "OK (skipped=2)"
    if len(lines) < 4 or lines[-1] != summary or lines[-2] != "" or lines[-4] != "-" * 70:
        return False
    total = re.fullmatch(r"Ran ([1-9][0-9]{0,8}) tests in [0-9]+(?:\.[0-9]+)?s", lines[-3])
    if not total or int(total[1]) <= len(FD_LINUX_PARENT_TESTS):
        return False
    expected_skips = []
    for method, reason in FD_LINUX_PARENT_TESTS.items():
        row = f"{method} (test_lab_fd_limit.ProducerTests.{method}) ... "
        expected = row + ("ok" if linux else f"skipped {reason!r}")
        if [line for line in lines if line.startswith(row)] != [expected]:
            return False
        if not linux:
            expected_skips.append(expected)
    return sorted(line for line in lines if " ... skipped " in line) == sorted(expected_skips)


def _checks(smoke_only):
    if not smoke_only:
        yield "unit_suite", UNIT_SUITE_ARGS, 0, _unit_suite
    yield "replay", ("purposeguard.replay", "--contract", "fixtures/synthetic/contracts/preview.json",
                     "--manifest", "fixtures/synthetic/manifests/preview.json",
                     "--trace", "fixtures/synthetic/traces/shared.jsonl"), 0, lambda text: _replay(json.loads(text))
    for candidate, exit_code, reason in (("same", 0, "scope_match"), ("changed", 1, "scope_changed"),
                                          ("unknown", 2, "invalid_manifest")):
        yield ("identity_" + candidate,
               ("purposeguard.assessment_identity", "--prior", IDENTITY + "prior.json",
                "--candidate", IDENTITY + f"candidate-{candidate}.json"),
               exit_code, lambda text, r=reason: (
                   (result := json.loads(text))["reason"] == r
                   and result["prior_evidence_applicable"] is (r == "scope_match")
               ))
    yield ("grouped_v2", ("purposeguard.grouped_benchmark", "--corpus", "grouped-v2"),
           0, lambda text: _grouped(json.loads(text)))
    yield "metadata", ("purposeguard.metadata_benchmark",), 0, lambda text: _metadata(json.loads(text))
    # Exercise both arms without starting the separately scheduled timing experiment.
    yield "audit_cost_check_only", ("purposeguard.audit_overhead", "--check-only"), 0, lambda text: (
        (report := json.loads(text))["status"] == "functional_checks_passed" and report["timed"] is False
    )
    # The staged-cost experiment is never measured by the release verifier.
    yield "audit_stage_cost_check_only", ("purposeguard.audit_stage_cost", "--check-only"), 0, lambda text: (
        json.loads(text) == {"status": "functional_checks_passed", "timed": False}
    )
    yield "witness_score_only", ("purposeguard.witness_benchmark", "--score-only"), 0, lambda text: (
        (report := json.loads(text))["timed"] is False and report["failures"] == []
        and isinstance(report["cases"], list) and len(report["cases"]) == 10
        and all(row["actual_replay_matches_oracle"] is True
                and all(row["methods"][method]["kernel_matches_oracle"] is True
                        and row["methods"][method]["finding_matches_oracle"] is True
                        for method in ("P", "B2")) for row in report["cases"])
    )
    for mode in ("read-write", "missing", "open-only"):
        yield "observer_" + mode, ("purposeguard.attempt_trial", mode), 0, lambda text, m=mode: _observer(json.loads(text), m)
    yield "offline_dashboard", ("purposeguard.compare_dashboard",), 0, _dashboard
    yield "walkthrough_snapshot", ("purposeguard", "compare", "--walkthrough"), 0, _walkthrough_snapshot
    yield "guided_preview", ("purposeguard.review_demo", "--task", "preview", "--read", "allow",
                              "--write", "deny", "--reviewed"), 0, lambda text: _guided(json.loads(text), False)
    yield "guided_export", ("purposeguard.review_demo", "--task", "export", "--read", "allow",
                             "--write", "allow", "--reviewed"), 0, lambda text: _guided(json.loads(text), True)
    yield "guided_blocked", ("purposeguard.review_demo", "--task", "export", "--read", "allow",
                              "--write", "deny", "--reviewed"), 0, lambda text: (
                                  (result := json.loads(text))["status"] == "blocked_by_demo_gate"
                                  and result["execution_attempted"] is False and result["report"] is None
                                  and result["observations"] == [])



    yield "guided_html_preview", ("purposeguard.review_report", "--task", "preview", "--read", "allow",
                                   "--write", "deny", "--reviewed"), 0, lambda text: _guided_report(text, True)
    yield "guided_html_blocked", ("purposeguard.review_report", "--task", "export", "--read", "allow",
                                   "--write", "deny", "--reviewed"), 0, lambda text: _guided_report(text, False)


    yield "static_metadata_intake", ("purposeguard.static_intake",), 0, lambda text: (
        (result := json.loads(text))["status"] == "candidate_for_review"
        and result["review_required"] is True and result["contract"] is None
        and result["declared_metadata"]["name"] == "jsonschema"
        and result["declared_metadata"]["version"] == "4.26.0"
        and result["candidate"]["permissions"] == {"read": "unknown", "write": "unknown", "network": "unknown"}
    )

    yield "cohort_declaration_rehearsal", ("purposeguard", "cohort-intake", "--manifest", "benchmark/cohort-intake-v1/rehearsal.json"), 0, _cohort_rehearsal


def _cohort_rehearsal(text):
    expected = {"schema_version": "1.0", "status": "declaration_valid_for_review_only",
                "scope": "synthetic_rehearsal", "manifest_sha256": "332c7eb46940d3ea6c9d673b7ee64bf92f6f1e96bd87a31aff1f70f96487d8e4",
                "development_groups": 1, "holdout_groups": 2, "holdout_cases": 8,
                "cell_counts": {"allow.complete": 2, "allow.partial": 2, "deny.complete": 2, "deny.partial": 2},
                "outcome_counts": {"conforms_on_observed_trace": 2, "violation": 3, "inconclusive": 3},
                "source_authenticated": False, "license_verified": False, "independence_verified": False,
                "reviewer_authenticated": False, "execution_authorized": False, "study_qualified": False}
    return text.strip() == json.dumps(expected, sort_keys=True, separators=(",", ":"))


def verify(smoke_only=False):
    results = []
    with tempfile.TemporaryDirectory(prefix="purposeguard-verify-") as scratch:
        for name, args, expected_code, check in _checks(smoke_only):
            try:
                code, text = _invoke(args, scratch)
                passed = code == expected_code and bool(check(text))
            except (OSError, ValueError, TypeError, KeyError, RecursionError, subprocess.SubprocessError):
                passed = False
            results.append({"check": name, "passed": passed})
    return {
        "mode": "smoke_only" if smoke_only else "full",
        "checks": results, "passed": bool(results) and all(row["passed"] for row in results),
        "scope": "Fixed offline regression checks only; not production release approval.",
    }


class _Parser(argparse.ArgumentParser):
    def error(self, _message):
        self.print_usage(sys.stderr)
        self.exit(2, "Invalid fixed verification arguments.\n")


def main(argv=None):
    parser = _Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--smoke-only", action="store_true", help="run fixed checks without unittest discovery")
    args = parser.parse_args(argv)
    try:
        outcome = verify(args.smoke_only)
    except OSError:
        outcome = {"passed": False, "error": "verification_environment_failed"}
    print(json.dumps(outcome, indent=2, sort_keys=True))
    return 0 if outcome["passed"] else 2


if __name__ == "__main__":
    raise SystemExit(main())

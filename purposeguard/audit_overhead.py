"""Fixed offline PGM pilot. Run with --check-only for untimed functional validation."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import time

from purposeguard.fixture_io import read_regular
from purposeguard.image_catalog_trial import EXPECTED, HEADER, ROOT
from purposeguard.render import render_report
from purposeguard.replay import replay

IMAGE = ROOT / "benchmark" / "metadata-v1" / "catalog.pgm"
DIGEST = "46a06d941d83b70259bd1afb1f0304201f53b193f56333cd8e1be248f56e5d07"
CATALOG = b'{"format": "P5", "height": 2, "maxval": 255, "width": 3}'
MODES = ("preview", "export")
WARMUPS, PAIRS = 3, 21


def _require(condition):
    if not condition:
        raise ValueError("fixed pilot check failed")


def _workload(folder, workflow, observe):
    """The same input, workload, output-byte check and scratch lifecycle in both arms."""
    data = read_regular(IMAGE, 128)
    if observe is not None:
        observe("file_read", "image-input")
    _require(len(data) == 17 and hashlib.sha256(data).hexdigest() == DIGEST)
    header = HEADER.match(data)
    _require(header is not None)
    width, height = map(int, header.groups())
    summary = {"format": "P5", "width": width, "height": height, "maxval": 255}
    _require(summary == EXPECTED and len(data) - header.end() == width * height)
    output = folder / "image-catalog.json"
    if workflow == "preview":
        _require(not output.exists())
        return summary, None
    with output.open("xb") as stream:
        stream.write(json.dumps(summary, sort_keys=True).encode("ascii"))
    if observe is not None:
        observe("file_write", "image-catalog")
    actual = read_regular(output, len(CATALOG))
    _require(actual == CATALOG and json.loads(actual) == EXPECTED)
    return summary, actual


def _run_arm(workflow, arm):
    _require(workflow in MODES and arm in ("baseline", "audit"))
    with tempfile.TemporaryDirectory(prefix="purposeguard-cost-") as temp:
        folder = Path(temp)
        if arm == "baseline":
            return (*_workload(folder, workflow, None), None, None)

        run_id = "catalog-cost-" + workflow
        events = []
        start = time.monotonic_ns()

        def observe(operation, resource):
            number = len(events) + 1
            events.append(dict(schema_version="1.0", run_id=run_id, event_id=f"e{number}",
                               sequence=number, elapsed_ns=time.monotonic_ns() - start,
                               actor_id="image-wrapper", op=operation, resource_id=resource,
                               result="success", observer="application"))

        summary, output = _workload(folder, workflow, observe)
        manifest = dict(schema_version="1.0", run_id=run_id, workflow_id=workflow,
                        run_health="complete", coverage_gaps=[], event_count=len(events),
                        observed_event_classes=["file_read", "file_write"],
                        resource_roles={"image-input": "fixture_input", "image-catalog": "fixture_output"})
        manifest_path, trace_path = folder / "manifest.json", folder / "events.jsonl"
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        trace_path.write_text("".join(json.dumps(e) + "\n" for e in events), encoding="utf-8")
        contract = ROOT / "fixtures" / "synthetic" / "contracts" / (workflow + ".json")
        report = replay(contract, manifest_path, trace_path)
        return summary, output, report, render_report(report)


def _verify(workflow, arm, result):
    """Compare the returned functional result to the fixed oracle outside the timed interval."""
    summary, output, report, html = result
    _require(summary == EXPECTED and output == (CATALOG if workflow == "export" else None))
    if arm == "baseline":
        _require(report is None and html is None)
        return
    conforms = "conforms_on_observed_trace"
    wanted = [("read_input", conforms, ["e1"], "observed")]
    wanted.append(("export_output", conforms, ["e2"], "observed") if workflow == "export"
                  else ("preview_no_output", "inconclusive", [], "insufficient"))
    _require(report["workflow_id"] == workflow and report["run_health"] == "complete"
             and report["coverage_gaps"] == [])
    _require([(f["rule_id"], f["verdict"], f["event_ids"], f["evidence_kind"])
              for f in report["findings"]] == sorted(wanted))
    _require(html.startswith("<!doctype html>") and html.endswith("</html>")
             and all(f"<code>{rule}</code>" in html for rule, *_ in wanted))


def _order(workflow, pair):
    baseline_first = (pair % 2 == 1) == (workflow == "preview")
    return ("baseline", "audit") if baseline_first else ("audit", "baseline")


def _block(workflow, rows, progress):
    for index in range(1, WARMUPS + 1):
        for arm in _order(workflow, index):
            progress.update(workflow=workflow, phase="warmup", pair=index, arm=arm)
            _verify(workflow, arm, _run_arm(workflow, arm))
    for index in range(1, PAIRS + 1):
        order = _order(workflow, index)
        elapsed = {}
        for arm in order:
            progress.update(workflow=workflow, phase="measured", pair=index, arm=arm)
            start = time.perf_counter_ns()
            result = _run_arm(workflow, arm)
            end = time.perf_counter_ns()
            _require(type(start) is int and type(end) is int and end > start)
            elapsed[arm] = end - start
            _verify(workflow, arm, result)
            del result  # Never charge prior arm report/HTML destruction to this arm's successor.
        rows.append(dict(pair=index, order=list(order), baseline_ns=elapsed["baseline"],
                         audit_ns=elapsed["audit"], delta_ns=elapsed["audit"] - elapsed["baseline"]))
    deltas = sorted(r["delta_ns"] for r in rows)
    return dict(pairs=rows, summary=dict(
        baseline_median_ns=sorted(r["baseline_ns"] for r in rows)[10],
        audit_median_ns=sorted(r["audit_ns"] for r in rows)[10],
        delta_median_ns=deltas[10], delta_q1_ns=deltas[5], delta_q3_ns=deltas[15],
        delta_iqr_ns=deltas[15] - deltas[5]))


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    if args not in ([], ["--check-only"]):
        print('{"error":"unsupported_arguments"}')
        return 2
    rows_by_mode = {mode: [] for mode in MODES}
    progress = {}
    try:
        if args:
            for workflow in MODES:
                for arm in ("baseline", "audit"):
                    _verify(workflow, arm, _run_arm(workflow, arm))
            output = dict(status="functional_checks_passed", timed=False)
        else:
            output = dict(protocol="PG-PERF-0001", clock="perf_counter_ns",
                          warmup_pairs_per_workflow=WARMUPS, measured_pairs_per_workflow=PAIRS,
                          workflows={mode: _block(mode, rows_by_mode[mode], progress) for mode in MODES})
    except Exception:
        # CLI is a privacy boundary: errors may contain local paths or raw evidence.
        # On a timed failure keep only completed pairs for the private run record;
        # do not publish an aggregate or mistake an incomplete batch for success.
        failure = dict(error="fixed_pilot_failed", status="invalid")
        if not args:
            failure.update(completed_pairs=rows_by_mode, failed_at=progress)
        print(json.dumps(failure, sort_keys=True))
        return 2
    print(json.dumps(output, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

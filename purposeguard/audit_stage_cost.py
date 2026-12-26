"""Fixed PG-PERF-0002 stage-cost pilot; no arbitrary inputs or target execution."""
from hashlib import sha256
from html.parser import HTMLParser
from importlib.metadata import version
import json
import re
from pathlib import Path
import statistics
import sys
from tempfile import TemporaryDirectory
import time

from purposeguard.audit_overhead import CATALOG, DIGEST, IMAGE
from purposeguard.contextual_compare import contextual_findings
from purposeguard.fixture_io import read_regular
from purposeguard.image_catalog_trial import EXPECTED, HEADER, ROOT
from purposeguard.render import render_report
from purposeguard.replay import replay
from purposeguard.schema_validation_trial import ROLES, _canonical, _pinned, _score_functional, _validate_record

WORKFLOWS = ("pgm.preview", "pgm.export", "schema.preview", "schema.export")
ARMS = ("A", "B", "C", "D")
WARMUPS, BLOCKS = 4, 24
WILLIAMS = tuple(tuple(s) for s in ("ABDC", "BCAD", "CDBA", "DACB"))
CONTRACT_PINS = {
    "preview": "f85e418b87f42bcb32c49c62948fe1a1b2cc464f884e9453ccd1f0f971763fd1",
    "export": "a41acda893fd39df8b79f9ab4ecb33acf11138715ce6d7e17fd2a8c43e0cc54e",
}
SCHEMA_CONTRACT_PINS = {
    "preview": "5d552b2877b39ed73fb5a80209f8f416551dfcefa308d5eebbd4a154b841461a",
    "export": "d69cf243896729f2be37481a50f9dda258c396f2bc4924b7203b527f51031433",
}
PGM_ROLES = {"image-input": "fixture_input", "image-catalog": "fixture_output"}
SCHEMA_SUMMARY = {"valid": True, "error_count": 0, "keywords": []}


def _require(ok):
    if not ok:
        raise ValueError("fixed pilot check failed")


def _order(workflow, index):
    _require(workflow in WORKFLOWS and type(index) is int and index >= 1)
    return WILLIAMS[(index - 1) % len(WILLIAMS)]


def _json_bytes(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii") + b"\n"


def _prepare_contracts(folder):
    """Prepare fixed contract snapshots and dependency check outside timing."""
    _require(version("jsonschema") == "4.26.0")
    source = read_regular(IMAGE, 128)
    _require(len(source) == 17 and sha256(source).hexdigest() == DIGEST)
    for name in ("schema.json", "valid.json", "oracle.json"):
        _pinned(name)
    result = {}
    for workflow in WORKFLOWS:
        family, mode = workflow.split(".")
        if family == "pgm":
            raw = read_regular(ROOT / "fixtures" / "synthetic" / "contracts" / (mode + ".json"), 4096)
            # The tracked text may have CRLF on Windows; pin canonical tracked LF bytes.
            raw = raw.replace(b"\r\n", b"\n")
            _require(sha256(raw).hexdigest() == CONTRACT_PINS[mode])
        else:
            effect = "allow" if mode == "export" else "deny"
            rules = [
                dict(id=rule, operation=op, role=ROLES[resource], result="success", effect=policy)
                for rule, op, resource, policy in (
                    ("schema_read", "file_read", "schema", "allow"),
                    ("instance_read", "file_read", "instance", "allow"),
                    ("report_write", "file_write", "report", effect))
            ]
            raw = _json_bytes(dict(schema_version="1.0", contract_id="schema." + mode + "." + effect,
                                   contract_version="1.0.0", workflow_id=mode,
                                   resource_roles=list(ROLES.values()),
                                   expected_event_classes=["file_read", "file_write"],
                                   direct_rules=rules, path_rules=[]))
            _require(len(raw) == 583 and sha256(raw).hexdigest() == SCHEMA_CONTRACT_PINS[mode])
        path = folder / (workflow + ".json")
        _write(path, raw)
        result[workflow] = path
    return result


def _write(path, raw):
    with path.open("xb") as stream:
        _require(stream.write(raw) == len(raw))


def _read_inputs(family, observe=None):
    def read(reader, resource):
        raw = reader()
        if observe is not None:
            observe("file_read", resource)
        return raw

    if family == "pgm":
        return (read(lambda: read_regular(IMAGE, 128), "image-input"),)
    return (read(lambda: _pinned("schema.json"), "schema"),
            read(lambda: _pinned("valid.json"), "instance"))


def _workload(folder, family, mode, observe):
    initial = _read_inputs(family, observe)
    if family == "pgm":
        _require(len(initial[0]) == 17 and sha256(initial[0]).hexdigest() == DIGEST)
        header = HEADER.match(initial[0])
        _require(header is not None)
        width, height = map(int, header.groups())
        summary = {"format": "P5", "height": height, "maxval": 255, "width": width}
        _require(len(initial[0]) - header.end() == width * height)
        name, resource = "image-catalog.json", "image-catalog"
        body = json.dumps(summary, sort_keys=True).encode("ascii")
    else:
        summary = _validate_record(json.loads(initial[0]), json.loads(initial[1]))
        name, resource = "report.json", "report"
        body = _canonical(summary)
    # The same tasks, independent readback and inventory in every arm.
    if mode == "export":
        _write(folder / name, body)
        if observe is not None:
            observe("file_write", resource)
    names = tuple(sorted(entry.name for entry in folder.iterdir()))
    actual = read_regular(folder / name, 128) if mode == "export" else None
    final = _read_inputs(family)  # supervisor readback, not an observed operation
    return summary, actual, names, initial, final


def _run_arm(workflow, arm, contract_path):
    """Time scratch creation through cleanup equally; C/D invoke production replay."""
    _require(workflow in WORKFLOWS and arm in ARMS)
    family, mode = workflow.split(".")
    run_id = "stage-cost." + workflow
    roles = PGM_ROLES if family == "pgm" else ROLES
    actor, observer = (("image-wrapper", "application") if family == "pgm"
                       else ("schema-worker", "schema-wrapper"))
    events = []
    manifest = manifest_raw = trace_raw = report = html = None
    with TemporaryDirectory(prefix="purposeguard-stage-cost-") as temp:
        root = Path(temp)
        # Deliberately retain the same directory layout in every arm.
        task = root / "task"
        task.mkdir()
        if arm != "A":
            origin = time.monotonic_ns()

            def observe(op, resource):
                seq = len(events) + 1
                events.append(dict(schema_version="1.0", run_id=run_id, event_id=f"e{seq}",
                                   sequence=seq, elapsed_ns=time.monotonic_ns() - origin,
                                   actor_id=actor, observer=observer, op=op,
                                   resource_id=resource, result="success"))
        else:
            observe = None
        functional = _workload(task, family, mode, observe)
        if arm != "A":
            manifest = dict(schema_version="1.0", run_id=run_id, workflow_id=mode,
                            run_health="complete", coverage_gaps=[], event_count=len(events),
                            observed_event_classes=["file_read", "file_write"], resource_roles=dict(roles))
            manifest_path, trace_path = root / "manifest.json", root / "events.jsonl"
            _write(manifest_path, _json_bytes(manifest))
            _write(trace_path, b"".join(_json_bytes(event) for event in events))
            # Actual file bytes, rather than a predicted size, before any replay.
            manifest_raw = read_regular(manifest_path, 4096)
            trace_raw = read_regular(trace_path, 8192)
            if arm in ("C", "D"):
                report = replay(contract_path, manifest_path, trace_path)
            if arm == "D":
                html = render_report(report)
    clean = not root.exists()
    return dict(functional=functional, manifest=manifest, manifest_raw=manifest_raw,
                trace_raw=trace_raw, events=events, report=report, html=html, clean=clean)


def _expected_events(family, mode):
    rows = ([("file_read", "image-input")] if family == "pgm"
            else [("file_read", "schema"), ("file_read", "instance")])
    if mode == "export":
        rows.append(("file_write", "image-catalog" if family == "pgm" else "report"))
    return rows


def _expected_findings(family, mode):
    yes = "conforms_on_observed_trace"
    if family == "pgm":
        result = [("read_input", yes, ["e1"], "observed")]
        rule, eid = ("export_output" if mode == "export" else "preview_no_output"), "e2"
    else:
        result = [("schema_read", yes, ["e1"], "observed"), ("instance_read", yes, ["e2"], "observed")]
        rule, eid = "report_write", "e3"
    result.append((rule, yes, [eid], "observed") if mode == "export"
                  else (rule, "inconclusive", [], "insufficient"))
    return sorted(result)


class _Offline(HTMLParser):
    """Reject active or external-resource markup; this is not a browser qualification."""
    tags = set("html head meta title style body main header p h1 h2 h3 dl div dt dd code section "
               "strong nav ul li a article footer".split())
    attrs = {"lang", "charset", "name", "content", "http-equiv", "id", "class", "aria-labelledby", "href"}

    def handle_starttag(self, tag, attrs):
        _require(tag in self.tags and len(attrs) == len(dict(attrs)))
        for key, value in attrs:
            _require(key in self.attrs and type(value) is str)
            if key == "href":
                _require(tag == "a" and value.startswith("#"))
            elif key == "http-equiv":
                _require(tag == "meta" and value.lower() == "content-security-policy")
            elif key == "name":
                _require(tag == "meta" and value == "viewport")

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)


def _verify(workflow, arm, result):
    family, mode = workflow.split(".")
    summary, body, names, initial, final = result["functional"]
    _require(result["clean"] is True and initial == final)
    expected_name = "image-catalog.json" if family == "pgm" else "report.json"
    _require(names == ((expected_name,) if mode == "export" else ()))
    if family == "pgm":
        _require(len(initial) == 1 and len(initial[0]) == 17 and sha256(initial[0]).hexdigest() == DIGEST
                 and summary == EXPECTED and body == (CATALOG if mode == "export" else None))
    else:
        _require(initial == (_pinned("schema.json"), _pinned("valid.json")) and summary == SCHEMA_SUMMARY)
        _score_functional("valid", mode, summary, len(names), body)
    manifest, events, report, html = (result[k] for k in ("manifest", "events", "report", "html"))
    manifest_raw, trace_raw = result["manifest_raw"], result["trace_raw"]
    if arm == "A":
        _require(events == [] and all(x is None for x in (manifest, manifest_raw, trace_raw, report, html)))
        return
    roles = PGM_ROLES if family == "pgm" else ROLES
    expected = _expected_events(family, mode)
    run_id = "stage-cost." + workflow
    _require(manifest == dict(schema_version="1.0", run_id=run_id, workflow_id=mode,
                              run_health="complete", coverage_gaps=[], event_count=len(expected),
                              observed_event_classes=["file_read", "file_write"], resource_roles=roles))
    _require(type(manifest_raw) is bytes and manifest_raw == _json_bytes(manifest)
             and type(trace_raw) is bytes and trace_raw == b"".join(_json_bytes(event) for event in events)
             and len(events) == len(expected))
    previous = -1
    actor, observer = (("image-wrapper", "application") if family == "pgm"
                       else ("schema-worker", "schema-wrapper"))
    for seq, (event, (op, resource)) in enumerate(zip(events, expected), 1):
        elapsed = event["elapsed_ns"]
        _require(type(elapsed) is int and elapsed >= 0 and elapsed >= previous)
        _require(event == dict(schema_version="1.0", run_id=run_id, event_id=f"e{seq}", sequence=seq,
                               elapsed_ns=elapsed, actor_id=actor, observer=observer, op=op,
                               resource_id=resource, result="success"))
        previous = elapsed
    if arm == "B":
        _require(report is None and html is None)
        return
    contract_id = "formatter." + mode if family == "pgm" else "schema." + mode + "." + (
        "allow" if mode == "export" else "deny")
    _require(report["schema_version"] == "1.0" and report["workflow_id"] == mode
             and report["run_id"] == run_id and report["contract_id"] == contract_id
             and report["contract_version"] == ("0.1.0" if family == "pgm" else "1.0.0")
             and report["run_health"] == "complete" and report["coverage_gaps"] == [])
    wanted = _expected_findings(family, mode)
    _require([(f["rule_id"], f["verdict"], f["event_ids"], f["evidence_kind"])
              for f in report["findings"]] == wanted)
    if arm == "C":
        _require(html is None)
    else:
        _require(type(html) is str and len(html.encode("utf-8")) <= 16384
                 and html.startswith("<!doctype html>") and html.endswith("</html>")
                 and all(f"<code>{rule}</code>" in html for rule, *_ in wanted)
                 and sorted(re.findall(r"<li><code>(e[0-9]+)</code></li>", html)) ==
                 sorted(eid for _, _, ids, _ in wanted for eid in ids)
                 and not re.search(r"<(?:script|iframe|object|embed|link|form|img|video|audio|svg)\b", html, re.I)
                 and not re.search(r'\b(?:src|srcset|on[a-z]+)\s*=|url\s*\(|@import', html, re.I)
                 and all(value.startswith("#") for value in re.findall(r'href="([^"]*)"', html, re.I)))
        parser = _Offline()
        parser.feed(html)
        parser.close()


def _check_baseline(workflow, result, contract_path):
    """Untimed check-only semantic parity; never used in recorded measurements."""
    reference = contextual_findings(json.loads(read_regular(contract_path, 4096)),
                                    result["manifest"], result["events"])
    actual = sorted((f["rule_id"], f["verdict"], f["event_ids"], f["evidence_kind"]) for f in reference)
    _require(actual == _expected_findings(*workflow.split(".")))


def _metrics(result):
    m, t, events = result["manifest_raw"], result["trace_raw"], result["events"]
    _require((m is None or type(m) is bytes and len(m) <= 4096)
             and (t is None or type(t) is bytes and len(t) <= 8192)
             and type(events) is list and len(events) <= 3)
    return dict(manifest_bytes=len(m) if m is not None else 0,
                trace_bytes=len(t) if t is not None else 0, event_count=len(events))


def _summary(rows):
    arms = {arm: sorted(row["arms"][arm]["elapsed_ns"] for row in rows) for arm in ARMS}
    deltas = {}
    for upper, lower in (("B", "A"), ("C", "B"), ("D", "C"), ("D", "A")):
        values = sorted(row["arms"][upper]["elapsed_ns"] - row["arms"][lower]["elapsed_ns"]
                        for row in rows)
        deltas[upper + "-" + lower] = dict(median_ns=statistics.median(values),
                                              q1_ns=values[5], q3_ns=values[17],
                                              iqr_ns=values[17] - values[5])
    return dict(arms={arm: dict(median_ns=statistics.median(v), p95_ns=v[22])
                      for arm, v in arms.items()}, deltas=deltas)


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    if args not in ([], ["--check-only"]):
        print('{"error":"unsupported_arguments","status":"invalid","timed":false}')
        return 2
    timed = not args
    rows = {workflow: [] for workflow in WORKFLOWS}
    partial = None
    progress = dict(workflow=None, phase="setup", block=None, arm=None)
    try:
        with TemporaryDirectory(prefix="purposeguard-stage-contracts-") as private:
            contracts = _prepare_contracts(Path(private))
            for workflow in WORKFLOWS:
                phases = (("warmup", WARMUPS), ("measured", BLOCKS)) if timed else (("check", 1),)
                for phase, count in phases:
                    for index in range(1, count + 1):
                        order = _order(workflow, index)
                        partial = dict(block=index, order=list(order), arms={}) if phase == "measured" else None
                        for arm in order:
                            progress = dict(workflow=workflow, phase=phase, block=index, arm=arm)
                            if phase == "measured":
                                start = time.perf_counter_ns()
                                result = _run_arm(workflow, arm, contracts[workflow])
                                end = time.perf_counter_ns()
                                _require(type(start) is int and type(end) is int and 0 <= start < end
                                         and end - start <= 60_000_000_000)
                                record = dict(elapsed_ns=end - start, verified=False)
                                partial["arms"][arm] = record
                                record.update(_metrics(result))
                            else:
                                result = _run_arm(workflow, arm, contracts[workflow])
                            _verify(workflow, arm, result)
                            if phase == "check" and arm == "D":
                                _check_baseline(workflow, result, contracts[workflow])
                            if phase == "measured":
                                record["verified"] = True
                            del result  # avoid charging prior result destruction to next arm
                        if phase == "measured":
                            rows[workflow].append(partial)
                            partial = None
            progress = dict(workflow=None, phase="cleanup", block=None, arm=None)
        if timed:
            output = dict(protocol="PG-PERF-0002", status="measured", timed=True, clock="perf_counter_ns",
                          warmup_blocks_per_workflow=WARMUPS, measured_blocks_per_workflow=BLOCKS,
                          workflows={w: dict(blocks=rows[w], summary=_summary(rows[w])) for w in WORKFLOWS})
        else:
            output = dict(status="functional_checks_passed", timed=False)
    except (Exception, KeyboardInterrupt):
        # Never expose paths, evidence, exception messages or an aggregate on failure.
        output = dict(protocol="PG-PERF-0002", error="fixed_pilot_failed", status="invalid", timed=timed)
        if timed:
            output.update(completed_blocks=rows, partial_block=partial, failed_at=progress)
        print(json.dumps(output, sort_keys=True, allow_nan=False))
        return 2
    print(json.dumps(output, sort_keys=True, allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

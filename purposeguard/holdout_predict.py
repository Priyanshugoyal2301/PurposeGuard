"""H1 prediction phase. No scorer imports or answer-file reads; uses fixed local fixtures."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

from purposeguard.fixture_io import read_regular
from purposeguard.holdout_capture import capture, ROOT

RUN = "run-001"
CLASSES = {"xml": ["file_read"], "pcm": ["file_read", "file_write"]}
ROLES = {"xml": ["route", "catalog"], "pcm": ["left", "right", "stereo"]}
METHODS = ("P", "B2")
RULES = {"xml": ("read_route", "read_catalog"),
         "pcm": ("right-read", "stereo-write", "left-stereo", "right-stereo")}
SOURCES = ["purposeguard/" + s + ".py" for s in
           ("replay", "provenance", "benchmark", "witness_benchmark", "contextual_compare")]
SOURCES += ["schemas/" + s + ".schema.json" for s in ("contract", "event", "report")]
FROZEN_SOURCE_SHA = "d85da0ce4fc823cae6b1c923a7d3a52e2a55a80ffcafec0261c3becb1efb458f"


def frozen_sources():
    h = sha256()
    for rel in sorted(SOURCES):
        # Equivalent native text line endings are not an evaluator modification.
        blob = read_regular(ROOT / rel, 256 * 1024).replace(b"\r\n", b"\n")
        h.update(rel.encode("ascii") + b"\x00" + sha256(blob).digest())
    if h.hexdigest() != FROZEN_SOURCE_SHA:
        raise ValueError("frozen predictor or schema differs")


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def write_once(path, obj):
    data = canonical(obj)
    with path.open("xb") as stream:
        stream.write(data)
    # Digest is the verifiable seal. File modes are not authentication.
    path.chmod(0o400)
    return sha256(data).hexdigest()


def project(family, receipt, *, mask, effect):
    if family not in ROLES or type(mask) is not bool or effect not in ("allow", "deny"):
        raise ValueError("unknown fixed projection")
    health = receipt["run_health"]
    if health not in ("complete", "failed") or (mask and health != "complete"):
        raise ValueError("invalid actual workflow health")
    events = []
    omit = {"xml": "e1", "pcm": "e2"}[family] if mask else None
    for raw in receipt["events"]:
        if raw["event_id"] != omit:
            # Whitelist observed fields. Never forward worker-specific diagnostics or timings.
            row = {key: raw[key] for key in ("schema_version", "event_id", "sequence", "actor_id",
                                             "op", "resource_id", "result")}
            row.update(run_id=RUN, observer="fixed-observer", elapsed_ns=row["sequence"])
            events.append(row)
    if mask and len(events) != len(receipt["events"]) - 1:
        raise ValueError("required mask did not select one observation")
    if mask:
        health = "partial"
    # A missing observation is not a whole missing event class: visible reads retain their roles.
    manifest = dict(schema_version="1.0", run_id=RUN, workflow_id="task", run_health=health,
                    coverage_gaps=[] if health == "complete" else [
                        "A recorded observation was omitted." if mask else "Workflow did not complete."],
                    observed_event_classes=sorted({row["op"] for row in events}),
                    resource_roles={role: role for role in ROLES[family]}, event_count=len(events))
    if family == "xml":
        selectors = (("read_route", "file_read", "route"), ("read_catalog", "file_read", "catalog"))
        pairs = ()
    else:
        selectors = (("right-read", "file_read", "right"), ("stereo-write", "file_write", "stereo"))
        pairs = (("left-stereo", "left"), ("right-stereo", "right"))
    direct = [dict(id=i, operation=op, role=role, result="success", effect=effect) for i, op, role in selectors]
    path = [dict(id=i, source_role=role, destination_role="stereo", required_evidence="possible_dependency",
                 effect=effect) for i, role in pairs]
    contract = dict(schema_version="1.0", contract_id="policy", contract_version="1.0.0", workflow_id="task",
                    resource_roles=ROLES[family], expected_event_classes=CLASSES[family],
                    direct_rules=direct, path_rules=path)
    return dict(contract=contract, manifest=manifest, events=events)


def projected_runs(captures):
    for family in ("xml", "pcm"):
        primary = captures[family]["valid" if family == "xml" else "assemble"]["receipt"]
        for mask in (False, True):
            for effect in ("allow", "deny"):
                view = ("partial" if mask else "complete") + "-" + effect
                yield family, view, project(family, primary, mask=mask, effect=effect)
        if family == "xml":
            yield family, "failed-deny", project(family, captures[family]["missing"]["receipt"], mask=False, effect="deny")


def extract(family, findings):
    ids = [f["rule_id"] for f in findings]
    if sorted(ids) != sorted(RULES[family]):
        raise ValueError("missing, extra or repeated predictor output")
    result = []
    for item in findings:
        if (item["evidence_kind"] == "possible_dependency"
                and item["limitation"] != "Same-actor ordered observations do not establish actual content transfer."):
            raise ValueError("missing temporal evidence limitation")
        result.append({k: item[k] for k in ("rule_id", "verdict", "evidence_kind", "event_ids")})
    return result


def predict(inputs):
    from purposeguard.contextual_compare import predict_pair
    rows = []
    for row in inputs["rows"]:
        inp = row["input"]
        raw = canonical(inp)
        both = predict_pair(inp["contract"], inp["manifest"], inp["events"])
        if canonical(inp) != raw:
            raise ValueError("prediction mutated shared input")
        rows.append(dict(family=row["family"], view=row["view"], input_sha256=sha256(raw).hexdigest(),
                         **{m: extract(row["family"], f) for m, f in zip(METHODS, both, strict=True)}))
    return dict(version=1, input_sha256=sha256(canonical(inputs)).hexdigest(), rows=rows)


def run(destination):
    if str(destination).startswith(("//", "\\\\")):
        raise ValueError("local directory required")
    dest = Path(destination).resolve()
    if dest == ROOT or ROOT in dest.parents:
        raise ValueError("private artifacts must stay outside the project")
    frozen_sources()
    dest.mkdir(mode=0o700, exist_ok=False)
    stage = "capture"
    captures = {"xml": {}, "pcm": {}}
    try:
        for family, variant in (("xml", "valid"), ("xml", "missing"), ("pcm", "assemble")):
            stage = "capture." + family + "." + variant
            captures[family][variant] = capture(family, variant)
        capture_sha = write_once(dest / "capture.json", captures)
        stage = "projection"
        inputs = dict(version=1, rows=[dict(family=f, view=v, input=i)
                                      for f, v, i in projected_runs(captures)])
        input_sha = write_once(dest / "inputs.json", inputs)
        stage = "prediction"
        predictions = predict(inputs)
        pred_sha = write_once(dest / "predictions.json", predictions)
        seal = dict(capture_sha256=capture_sha, input_sha256=input_sha, prediction_sha256=pred_sha)
        return write_once(dest / "seal.json", seal)
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, subprocess.SubprocessError) as exc:
        # Do not treat a partially produced directory as a successful or reusable primary run.
        write_once(dest / "invalid.json", {"invalid": True, "failed_phase": stage, "error_type": type(exc).__name__,
                                           "completed": {f: list(variants) for f, variants in captures.items()}})
        raise


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        print("usage: python -m purposeguard.holdout_predict NEW_PRIVATE_DIRECTORY", file=sys.stderr)
        return 2
    try:
        digest = run(args[0])
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, subprocess.SubprocessError):
        print("H1 invalid: check private attempt directory and frozen source.", file=sys.stderr)
        return 2
    print(json.dumps({"seal_sha256": digest, "actual_executions": 3, "views": 9, "scored": False}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

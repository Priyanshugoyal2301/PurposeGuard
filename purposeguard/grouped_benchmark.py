"""Score the frozen benign grouped corpus through the offline replay CLI."""
import json
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from purposeguard.benchmark import ROOT, YES, NO, UNKNOWN, _direct, _reference_path

DATA = ROOT / "benchmark" / "grouped"


def _inputs(name, spec):
    _, workflow = name.split(".")
    target = spec["role"]
    source = "fixture_input"
    direct = dict(id="write", operation="file_write", role=target, result="success", effect=spec["effect"])
    path = dict(id="path", source_role=source, destination_role=target, effect=spec["effect"], required_evidence="possible_dependency")
    common = dict(schema_version="1.0")
    normalized = [event if isinstance(event, list) else (event, name.split(".")[0], "success")
                  for event in spec["events"]]
    ops = [op for op, _, _ in normalized]
    events = [
        dict(common, run_id=name, event_id=f"e{i}", sequence=i, elapsed_ns=i * 100,
             actor_id=actor, op=op, resource_id="src" if op == "file_read" else "dst",
             result=result, observer="synthetic")
        for i, (op, actor, result) in enumerate(normalized, 1)
    ]
    contract = dict(common, workflow_id=workflow, contract_id=name, contract_version="0.1.0",
                    resource_roles=[source, target], expected_event_classes=["file_read", "file_write"],
                    direct_rules=[direct], path_rules=[path])
    missing = sorted({"file_read", "file_write"} - set(ops))
    manifest = dict(common, workflow_id=workflow, run_id=name, run_health=spec["health"],
                    coverage_gaps=missing, observed_event_classes=sorted(set(ops)),
                    resource_roles={"src": source, "dst": target}, event_count=len(events))
    return contract, manifest, events


def _cli(contract, manifest, events):
    with TemporaryDirectory(dir=ROOT) as folder:
        folder = Path(folder)
        c, m, t = (folder / name for name in ("contract.json", "manifest.json", "trace.jsonl"))
        for path, payload in ((c, json.dumps(contract)), (m, json.dumps(manifest)),
                              (t, "".join(json.dumps(event) + "\n" for event in events))):
            path.write_text(payload, encoding="utf-8")
        result = subprocess.run([sys.executable, "-B", "-m", "purposeguard.replay", "--contract", str(c),
                                 "--manifest", str(m), "--trace", str(t)], cwd=ROOT, check=True,
                                capture_output=True, text=True, timeout=10)
    return {finding["rule_id"]: finding["verdict"] for finding in json.loads(result.stdout)["findings"]}


def evaluate(data=DATA, *, require_split=False):
    corpus = json.loads((data / "corpus.json").read_text(encoding="utf-8"))
    split_path = data / "split.json"
    if require_split or split_path.exists():
        from purposeguard.split_guard import check_split

        split = json.loads(split_path.read_text(encoding="utf-8"))
        check_split(split)
        registry = {entry["case_id"]: entry["family"] for entry in split if entry["split"] == "holdout"}
        if set(registry) != set(corpus):
            raise ValueError("Split/corpus case mismatch")
        if any(name.split(".")[0] != family for name, family in registry.items()):
            raise ValueError("Split/corpus family mismatch")
    rows = []
    for name, spec in sorted(corpus.items()):
        contract, manifest, events = _inputs(name, spec)
        result = _cli(contract, manifest, events)
        common = events, manifest["resource_roles"], manifest["run_health"]
        rows.append(dict(case=name, group=name.split(".")[0],
                         B2=[_direct(*common, contract["direct_rules"][0]),
                             _reference_path(*common, contract["path_rules"][0])],
                         P=[result["write"], result["path"]]))
    # Oracle is opened only after all method outputs have been obtained.
    oracle = json.loads((data / "oracle.json").read_text(encoding="utf-8"))
    if set(oracle) != set(corpus):
        raise ValueError("Corpus/oracle case mismatch")
    if any(not isinstance(row, list) or len(row) != 2 or any(v not in (YES, NO, UNKNOWN) for v in row)
           for row in oracle.values()):
        raise ValueError("Invalid oracle verdict row")
    counts = {}
    for group in sorted({row["group"] for row in rows}):
        group_rows = [row for row in rows if row["group"] == group]
        counts[group] = {}
        for method in ("B2", "P"):
            counts[group][method] = {}
            for i, endpoint in enumerate(("write_authorization", "possible_dependency")):
                pairs = [(oracle[row["case"]][i], row[method][i]) for row in group_rows]
                matrix = {e: {p: pairs.count((e, p)) for p in (YES, NO, UNKNOWN)} for e in (YES, NO, UNKNOWN)}
                counts[group][method][endpoint] = matrix
    return {"scope": "Small frozen synthetic grouped feasibility corpus, not a publication-scale experiment.",
            "endpoints": ["write_authorization", "possible_dependency"],
            "counts": counts, "cases": [dict(row, expected=oracle[row["case"]]) for row in rows]}


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--corpus", choices=("grouped", "grouped-v2"), default="grouped")
    args = parser.parse_args()
    result = evaluate(DATA.parent / args.corpus, require_split=args.corpus == "grouped-v2")
    print(json.dumps(result, indent=2, sort_keys=True))

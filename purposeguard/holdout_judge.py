"""Score sealed H1 predictions; never launch a worker or invoke a predictor."""
import argparse
from hashlib import sha256
import json
import re
from pathlib import Path
import sys

from purposeguard.fixture_io import read_regular

BASE = Path(__file__).resolve().parents[1] / "benchmark" / "holdout-v1"
PINS = {"xml": "3c71d122f5d5c5b275e0f446c3346c7807582af33bfbf3fde63726eae78658a8",
        "pcm": "b48fb2cfd04f4cd43d9838e1f889f40ad725985bad0926915e8b22456794fbee"}
C, V, U = "conforms_on_observed_trace", "violation", "inconclusive"
VERDICTS = (C, V, U)
METHODS = ("P", "B2")
LIMIT = 512 * 1024


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def fields(obj, *names):
    require(isinstance(obj, dict) and set(obj) == set(names), "unexpected fields")


def unique_pairs(items):
    d = dict(items)
    require(len(d) == len(items), "duplicate JSON key")
    return d


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def digest(raw):
    return sha256(raw).hexdigest()


def checked_json(path, expected, cap, *, require_canonical=True):
    raw = read_regular(path, cap)
    require(digest(raw) == expected, "pinned artifact digest mismatch")
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_pairs)
    if require_canonical:
        require(raw == canonical(data), "noncanonical artifact encoding")
    return data


def load_sealed(folder, seal_sha):
    require(not str(folder).startswith(("//", "\\\\")), "local directory required")
    require(not (folder / "invalid.json").exists(), "invalid primary run")
    seal = checked_json(folder / "seal.json", seal_sha, 4096)
    fields(seal, "input_sha256", "prediction_sha256", "capture_sha256")
    inputs = checked_json(folder / "inputs.json", seal["input_sha256"], LIMIT)
    predictions = checked_json(folder / "predictions.json", seal["prediction_sha256"], LIMIT)
    captures = checked_json(folder / "capture.json", seal["capture_sha256"], LIMIT)
    fields(inputs, "version", "rows")
    fields(predictions, "version", "input_sha256", "rows")
    require(type(inputs["version"]) is int and inputs["version"] == 1 and
            type(predictions["version"]) is int and predictions["version"] == 1, "bad version")
    require(predictions["input_sha256"] == seal["input_sha256"], "prediction inputs differ")
    return inputs["rows"], predictions["rows"], seal, captures


def check_capture_bindings(inputs, captures):
    """Check that view projections correspond to the specified sealed receipts, not new runs."""
    fields(captures, "xml", "pcm")
    fields(captures["xml"], "valid", "missing")
    fields(captures["pcm"], "assemble")
    facts = {("xml", "valid"): ("complete", 0, ["route", "catalog"]),
             ("xml", "missing"): ("failed", 3, ["route", "catalog"]),
             ("pcm", "assemble"): ("complete", 0, ["left", "right", "stereo"])}
    for (family, variant), (health, rc, roles) in facts.items():
        cap = captures[family][variant]
        fields(cap, "receipt", "checks")
        receipt, checks = cap["receipt"], cap["checks"]
        require(checks["cleanup_verified"] is True and type(checks["exit_code"]) is int and
                checks["exit_code"] == rc and receipt["run_health"] == health, "invalid execution status")
        if family == "xml":
            missing = variant == "missing"
            require(receipt["case"] == variant and checks["domain_status"] == receipt["status"] ==
                    ("broken_reference" if missing else "valid") and
                    receipt["missing_ids"] == (["D"] if missing else []) and
                    receipt["catalog_id_count"] == receipt["route_stop_count"] == 3, "XML outcome mismatch")
        else:
            require(checks["output_bytes"] == 50 and checks["decoded_frames"] == 3 and
                    checks["output_sha256"] == "91e7794d5e01e63184196b48f1ffc4a0121941a4d366b8931d07b841bc372ee1",
                    "PCM outcome mismatch")
        events = receipt["events"]
        require(len(events) == len(roles), "raw event count mismatch")
        for seq, (e, role) in enumerate(zip(events, roles), 1):
            require(e["event_id"] == f"e{seq}" and type(e["sequence"]) is int and e["sequence"] == seq and
                    e["resource_id"] == role and e["result"] == "success" and
                    e["actor_id"] == ("validator" if family == "xml" else "assembler") and
                    e["op"] == ("file_write" if role == "stereo" else "file_read"), "raw event mismatch")
    for row in inputs:
        family, health = row["family"], row["view"].split("-")[0]
        variant = "assemble" if family == "pcm" else ("missing" if health == "failed" else "valid")
        raw = captures[family][variant]["receipt"]["events"]
        omit = ({"xml":"e1", "pcm":"e2"}[family] if health == "partial" else None)
        expected = [dict(e, run_id="run-001", observer="fixed-observer", elapsed_ns=e["sequence"])
                    for e in raw if e["event_id"] != omit]
        actual = row["input"]
        require(canonical(actual["events"]) == canonical(expected) and
                actual["manifest"]["observed_event_classes"] == sorted({e["op"] for e in expected}),
                "sealed input not the specified projection of captured events")


def load_oracles():
    docs = {fam: checked_json(BASE / fam / "oracle.json", sha, 16 * 1024, require_canonical=False)
            for fam, sha in PINS.items()}
    answers = {("xml", row["id"]): row["expected"] for row in docs["xml"]["views"]}
    answers.update({("pcm", view): result for view, result in docs["pcm"]["views"].items()})
    return answers


def index(rows, key):
    require(isinstance(rows, list), "list required")
    out = {key(row): row for row in rows}
    require(len(out) == len(rows), "duplicate row or rule")
    return out


def compare_cells(inputs, preds, answers):
    def by_view(row):
        return row["family"], row["view"]

    ins, ps = index(inputs, by_view), index(preds, by_view)
    require(ins.keys() == ps.keys() == answers.keys(), "missing or extra view")
    cells = []
    for k, expected in sorted(answers.items()):
        inp, pred = ins[k], ps[k]
        fields(inp, "family", "view", "input")
        fields(pred, "family", "view", "input_sha256", *METHODS)
        data = inp["input"]
        fields(data, "contract", "manifest", "events")
        require(pred["input_sha256"] == digest(canonical(data)), "view input digest mismatch")
        rules = data["contract"]["direct_rules"] + data["contract"]["path_rules"]
        by_id = index(rules, lambda r: r["id"])
        require(by_id.keys() == expected.keys(), "unexpected contract endpoints")
        path_ids = {r["id"] for r in data["contract"]["path_rules"]}
        health, effect = k[1].split("-")
        man, events = data["manifest"], data["events"]
        require(man["run_health"] == health and all(r["effect"] == effect for r in rules),
                "view policy or health mismatch")
        require(man["event_count"] == len(events) and bool(man["coverage_gaps"]) == (health != "complete"),
                "coverage declaration mismatch")
        seen = [e["event_id"] for e in events]
        require(len(set(seen)) == len(seen), "duplicate event")
        methods = {m: index(pred[m], lambda r: r["rule_id"]) for m in METHODS}
        require(all(rows.keys() == expected.keys() for rows in methods.values()), "missing or extra rule")
        for rule, truth in sorted(expected.items()):
            cell = dict(family=k[0], view=k[1], rule=rule, kind="path" if rule in path_ids else "direct",
                        expected=truth)
            for method, rows in methods.items():
                row = rows[rule]
                fields(row, "rule_id", "verdict", "event_ids", "evidence_kind")
                ids = row["event_ids"]
                require(row["verdict"] in VERDICTS and
                        row["evidence_kind"] in ("insufficient", "observed", "possible_dependency") and
                        isinstance(ids, list) and len(ids) <= 128 and
                        all(isinstance(i, str) and re.fullmatch(r"e[1-9][0-9]{0,8}", i) for i in ids),
                        "invalid prediction fields")
                # Keep well-typed wrong findings (including wrong witness IDs) as errors, not exclusions.
                cell[method] = {key: row[key] for key in ("verdict", "evidence_kind", "event_ids")}
            cells.append(cell)
    return cells


def ratio(num, den):
    return num / den if den else None


def measure(cells, method):
    matrix = {v: dict.fromkeys(VERDICTS, 0) for v in VERDICTS}
    for cell in cells:
        matrix[cell["expected"]["verdict"]][cell[method]["verdict"]] += 1
    support = {v: sum(matrix[v].values()) for v in VERDICTS}
    recalls = [ratio(matrix[v][v], support[v]) for v in (C, V)]
    n = len(cells)
    exact = sum(cell[method] == cell["expected"] for cell in cells)
    abstain = sum(matrix[v][U] for v in VERDICTS)
    decided = n - abstain
    adjudicable = support[C] + support[V]
    return dict(cells=n, correct_verdict=sum(matrix[v][v] for v in VERDICTS), exact=exact,
                exact_rate=ratio(exact, n), confusion=matrix, reported_decisions=decided,
                coverage=ratio(decided, n), expected_decidable=adjudicable,
                expected_decidable_coverage=ratio(adjudicable - matrix[C][U] - matrix[V][U], adjudicable),
                conform_recall=recalls[0], violation_recall=recalls[1],
                strict_balanced_accuracy=sum(recalls)/2 if None not in recalls else None,
                expected_inconclusive=support[U], correct_abstentions=matrix[U][U],
                unsupported_decisions=support[U]-matrix[U][U])


def diff(a, b):
    return a-b if a is not None and b is not None else None


def paired(cells):
    stats = {m: measure(cells, m) for m in METHODS}
    counts = dict.fromkeys(("both_correct", "P_only", "B2_only", "both_wrong"), 0)
    for cell in cells:
        p, b = (cell[m] == cell["expected"] for m in METHODS)
        counts[("both_correct" if b else "P_only") if p else ("B2_only" if b else "both_wrong")] += 1
    return dict(methods=stats, paired_exact=counts,
                P_minus_B2={k: diff(stats["P"][k], stats["B2"][k]) for k in
                            ("exact_rate", "strict_balanced_accuracy")})


def summarize(cells):
    fams = sorted({cell["family"] for cell in cells})
    groups = {f: paired([c for c in cells if c["family"] == f]) for f in fams}
    macro = {}
    for key in ("exact_rate", "strict_balanced_accuracy"):
        admissible = [f for f in fams if all(groups[f]["methods"][m][key] is not None for m in METHODS)]
        means = {m: ratio(sum(groups[f]["methods"][m][key] for f in admissible), len(admissible))
                 for m in METHODS}
        macro[key] = dict(families=admissible, means=means, P_minus_B2=diff(means["P"], means["B2"]))
    mismatches = [dict(family=c["family"], view=c["view"], rule=c["rule"], method=m,
                       expected=c["expected"], actual=c[m]) for c in cells for m in METHODS
                  if c["expected"] != c[m]]
    return dict(families=groups, pooled=paired(cells), family_macro=macro,
                by_endpoint_kind={kind: paired([c for c in cells if c["kind"] == kind])
                                  for kind in ("direct", "path")}, mismatches=mismatches)


def evaluate(folder, seal_sha):
    inputs, preds, seal, captures = load_sealed(folder, seal_sha)
    check_capture_bindings(inputs, captures)
    # Only now open the pinned answer files. No predictor is called by the judge.
    cells = compare_cells(inputs, preds, load_oracles())
    require(len(cells) == 26 and len(inputs) == 9, "H1 count mismatch")
    result = summarize(cells)
    return dict(study="H1", sealed_artifacts=seal, seal_sha256=seal_sha,
                underlying_executions=3, views=9, counterfactual_replays=6,
                independent_unit="authored workflow family, not cell or replay", **result)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--seal-sha256", required=True, help="digest recorded before oracle scoring")
    args = parser.parse_args(argv)
    try:
        result = evaluate(args.directory, args.seal_sha256)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        print(json.dumps({"error": "holdout_judge_invalid_input"}))
        return 2
    print(json.dumps(result, sort_keys=True, indent=2, allow_nan=False))
    return 1 if result["mismatches"] else 0


if __name__ == "__main__":
    sys.exit(main())

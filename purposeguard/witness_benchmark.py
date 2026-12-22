"""Benchmark two witness-selection kernels on a small frozen synthetic corpus."""
import argparse
import json
from pathlib import Path
import platform
from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter_ns

from purposeguard.provenance import candidate_path
from purposeguard.replay import InputError, _document, _identifier, _validate, _validator, replay


ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "benchmark" / "witness-v1" / "cases.json"
SOURCE, DESTINATION = "fixture_input", "fixture_output"
ALLOW, DENY, UNKNOWN = "conforms_on_observed_trace", "violation", "inconclusive"
CASE_FIELDS = {"id", "events", "roles", "health", "effect", "admissible_kernel_pairs",
               "expected_path_verdict"}
EVENT_FIELDS = {"actor_id", "event_id", "op", "resource_id", "result", "sequence"}
WARMUP, REPEATS, BATCH = 10, 21, 100
MAX_EVENTS = 128


def pairwise_witness(events, roles, source_role, destination_role):
    """Independent read-first reference; this benchmark bounds inputs before dispatch."""
    for read in events:
        if (read["op"] != "file_read" or read["result"] != "success"
                or roles[read["resource_id"]] != source_role):
            continue
        for write in events:
            if (write["sequence"] > read["sequence"] and write["actor_id"] == read["actor_id"]
                    and write["op"] == "file_write" and write["result"] == "success"
                    and roles[write["resource_id"]] == destination_role):
                return read["event_id"], write["event_id"]
    return None


def _prepare(case, validator):
    if (not isinstance(case, dict) or case.keys() != CASE_FIELDS or not _identifier(case["id"])
            or case["health"] not in ("complete", "partial", "failed")
            or case["effect"] not in ("allow", "deny")
            or case["expected_path_verdict"] not in (ALLOW, DENY, UNKNOWN)):
        raise InputError("invalid frozen case")
    aliases, raw = case["roles"], case["events"]
    if (not isinstance(aliases, dict)
            or any(not _identifier(key) or not _identifier(role) for key, role in aliases.items())
            or not {SOURCE, DESTINATION} <= set(aliases.values())
            or not isinstance(raw, list) or not 1 <= len(raw) <= MAX_EVENTS):
        raise InputError("invalid frozen observation scope")
    ordered, by_id = [], {}
    previous = -1
    for event in raw:
        if (not isinstance(event, dict) or event.keys() != EVENT_FIELDS
                or type(event["sequence"]) is not int):
            raise InputError("invalid frozen observation")
        item = dict(event, schema_version="1.0", run_id=case["id"],
                    elapsed_ns=event["sequence"] * 100, observer="synthetic")
        _validate(validator, item, "witness event")
        seq, eid = item["sequence"], item["event_id"]
        if seq <= previous or eid in by_id or item["resource_id"] not in aliases:
            raise InputError("inconsistent frozen event order, ID or role")
        previous = seq
        by_id[eid] = item
        ordered.append(item)
    pairs = case["admissible_kernel_pairs"]
    if not isinstance(pairs, list):
        raise InputError("invalid frozen witness oracle")
    allowed = set()
    for pair in pairs:
        if (not isinstance(pair, list) or len(pair) != 2
                or any(not _identifier(eid) or eid not in by_id for eid in pair)):
            raise InputError("invalid frozen witness pair")
        read, write = (by_id[eid] for eid in pair)
        if (read["op"] != "file_read" or write["op"] != "file_write"
                or read["result"] != "success" or write["result"] != "success"
                or read["actor_id"] != write["actor_id"] or read["sequence"] >= write["sequence"]
                or aliases[read["resource_id"]] != SOURCE or aliases[write["resource_id"]] != DESTINATION
                or tuple(pair) in allowed):
            raise InputError("unsupported or duplicate frozen witness pair")
        allowed.add(tuple(pair))
    return ordered, allowed


def _kernel_ok(pair, allowed):
    return pair in allowed if isinstance(pair, tuple) else pair is None and not allowed


def _visible(pair, health, effect):
    if pair and health != "failed" and (effect == "deny" or health == "complete"):
        return dict(verdict=DENY if effect == "deny" else ALLOW, event_ids=list(pair),
                    evidence_kind="possible_dependency",
                    limitation="Ordered observations do not establish actual content transfer.")
    return dict(verdict=UNKNOWN, event_ids=[], evidence_kind="insufficient",
                limitation="Insufficient evidence for this possible dependency rule.")


def _finding_ok(finding, expected, allowed):
    if finding["verdict"] != expected:
        return False
    ids, kind = finding["event_ids"], finding["evidence_kind"]
    limit = finding["limitation"].casefold()
    if expected == UNKNOWN:
        return not ids and kind == "insufficient" and "insufficient" in limit
    return (tuple(ids) in allowed and kind == "possible_dependency"
            and "do not establish actual content transfer" in limit)


def _actual_replay(case, events):
    """Production adapter check, deliberately outside all timed work."""
    health = case["health"]
    common = dict(schema_version="1.0", workflow_id="witness-development")
    contract = dict(common, contract_id=case["id"], contract_version="1.0.0",
                    resource_roles=sorted(set(case["roles"].values())),
                    expected_event_classes=["file_read", "file_write"], direct_rules=[],
                    path_rules=[dict(id="path", source_role=SOURCE, destination_role=DESTINATION,
                                     effect=case["effect"], required_evidence="possible_dependency")])
    manifest = dict(common, run_id=case["id"], run_health=health,
                    observed_event_classes=["file_read", "file_write"],
                    coverage_gaps=[] if health == "complete" else ["Synthetic coverage limitation."],
                    resource_roles=case["roles"], event_count=len(events))
    with TemporaryDirectory(prefix="purposeguard-witness-") as tmp:
        root = Path(tmp)
        c, m, t = (root / name for name in ("contract.json", "manifest.json", "events.jsonl"))
        c.write_text(json.dumps(contract), encoding="utf-8")
        m.write_text(json.dumps(manifest), encoding="utf-8")
        t.write_text("".join(json.dumps(event) + "\n" for event in events), encoding="utf-8")
        finding, = replay(c, m, t)["findings"]
    return finding


def _batch(kernel, args):
    start = perf_counter_ns()
    for _ in range(BATCH):
        kernel(*args)
    return perf_counter_ns() - start


def _timing(args):
    for _ in range(WARMUP):
        candidate_path(*args)
        pairwise_witness(*args)
    durations_p, durations_b2 = [], []
    for repeat in range(REPEATS):
        if repeat % 2 == 0:
            p, b2 = _batch(candidate_path, args), _batch(pairwise_witness, args)
        else:
            b2, p = _batch(pairwise_witness, args), _batch(candidate_path, args)
        durations_p.append(p)
        durations_b2.append(b2)
    return dict(
        p_median_ns_per_call=median(durations_p) / BATCH,
        b2_median_ns_per_call=median(durations_b2) / BATCH,
        p_minus_b2_paired_median_ns_per_call=median(
            p - b2 for p, b2 in zip(durations_p, durations_b2)
        ) / BATCH,
    )


def evaluate(*, score_only=False):
    cases = _document(CORPUS, "frozen witness corpus")
    if not isinstance(cases, list) or len(cases) != 10:
        raise InputError("expected ten frozen cases")
    validator = _validator("event")
    prepared = [_prepare(case, validator) for case in cases]
    if len({case["id"] for case in cases}) != len(cases):
        raise InputError("duplicate frozen case ID")

    rows = []
    for case, (events, allowed) in zip(cases, prepared):
        args = (events, case["roles"], SOURCE, DESTINATION)
        expected = case["expected_path_verdict"]
        methods = {}
        for label, kernel in (("P", candidate_path), ("B2", pairwise_witness)):
            pair = kernel(*args)
            finding = _visible(pair, case["health"], case["effect"])
            methods[label] = dict(kernel_pair=pair, kernel_matches_oracle=_kernel_ok(pair, allowed),
                                  finding=finding, finding_matches_oracle=_finding_ok(finding, expected, allowed))
        row = dict(case=case["id"], event_count=len(events), health=case["health"],
                   effect=case["effect"], expected_verdict=expected, allowed_kernel_pairs=sorted(allowed),
                   methods=methods, raw_pair_tie=methods["P"]["kernel_pair"] == methods["B2"]["kernel_pair"])
        if not score_only:
            row["timing"] = _timing(args)
        rows.append(row)

    # Production replay's extra witness call must not enter or warm up these timed comparisons.
    for row, case, (events, allowed) in zip(rows, cases, prepared):
        actual = _actual_replay(case, events)
        row["actual_replay"] = actual
        row["actual_replay_matches_oracle"] = _finding_ok(actual, row["expected_verdict"], allowed)
    failures = [row["case"] for row in rows if not row["actual_replay_matches_oracle"] or not all(
        method["kernel_matches_oracle"] and method["finding_matches_oracle"]
        for method in row["methods"].values()
    )]
    return dict(
        scope="Synthetic development evidence; no exact byte-flow or general performance claim.",
        timing_scope="In-memory witness selection only; excludes I/O, validation, replay and scoring.",
        timing_protocol=dict(clock="perf_counter_ns", warmup_per_method=WARMUP,
                             paired_batches=REPEATS, calls_per_batch=BATCH, alternating_order=True),
        environment=dict(python=platform.python_version(), platform=platform.platform()),
        timed=not score_only, failures=failures, cases=rows,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--score-only", action="store_true", help="do not collect timing")
    args = parser.parse_args()
    try:
        result = evaluate(score_only=args.score_only)
    except (OSError, InputError):
        print(json.dumps({"error": {"code": "witness_benchmark_failed",
                                   "message": "The frozen witness comparison could not complete."}}))
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 1 if result["failures"] else 0


if __name__ == "__main__":
    raise SystemExit(main())

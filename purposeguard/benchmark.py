"""Run a small deterministic smoke benchmark on the checked-in synthetic fixtures."""
import json
from pathlib import Path

from purposeguard.replay import replay

ROOT = Path(__file__).resolve().parents[1]
INPUTS = ROOT / "fixtures" / "synthetic"
YES, NO, UNKNOWN = "violation", "conforms_on_observed_trace", "inconclusive"


def _json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def _direct(events, roles, health, rule):
    scoped = [e for e in events if e["op"] == rule["operation"] and roles[e["resource_id"]] == rule["role"]]
    has_match = any(e["result"] == rule["result"] for e in scoped)
    if health != "failed" and rule["effect"] == "deny" and has_match:
        return YES
    if health == "complete" and (has_match if rule["effect"] == "allow" else scoped):
        return NO
    return UNKNOWN


def _reference_path(events, roles, health, rule):
    """Small independent pairwise reference, not the production linear witness implementation."""
    if len(events) > 128:
        raise ValueError("smoke reference only supports up to 128 observations")
    seen = any(
        r["sequence"] < w["sequence"] and r["actor_id"] == w["actor_id"]
        for r in events
        if r["op"] == "file_read" and r["result"] == "success"
        and roles[r["resource_id"]] == rule["source_role"]
        for w in events
        if w["op"] == "file_write" and w["result"] == "success"
        and roles[w["resource_id"]] == rule["destination_role"]
    )
    if not seen or health == "failed":
        return UNKNOWN
    if rule["effect"] == "deny":
        return YES
    return NO if health == "complete" else UNKNOWN


def evaluate():
    oracle = _json(ROOT / "benchmark" / "oracle" / "expected.json")
    rows = []
    for name, case in sorted(oracle.items()):
        c = INPUTS / "contracts" / f"{case['contract']}.json"
        m = INPUTS / "manifests" / f"{case['manifest']}.json"
        t = INPUTS / "traces" / f"{case['trace']}.jsonl"
        findings = {x["rule_id"]: x for x in replay(c, m, t)["findings"]}
        contract, manifest = _json(c), _json(m)
        events = [json.loads(line) for line in t.read_text(encoding="utf-8").splitlines()]
        roles, health = manifest["resource_roles"], manifest["run_health"]
        if "expected_exact_dependency" in case:
            # Exact byte influence is not a report output. The methods only consume event metadata.
            rows.append(dict(case=name, endpoint="exact_content_dependency", illustrative_limit=UNKNOWN, scored=False))
            continue
        for rid, expected in case["expected"].items():
            rule = next(x for x in contract["direct_rules"] if x["id"] == rid)
            generic = dict(operation="file_write", role="fixture_output", result="success", effect="deny")
            contextual = _direct(events, roles, health, rule)
            rows.append(dict(case=name, endpoint="output_write_authorization", expected=expected, run_health=health,
                             B0=_direct(events, roles, health, generic), B1=contextual,
                             B2=contextual, P=findings[rid]["verdict"]))
    writes = [r for r in rows if r["endpoint"] == "output_write_authorization"]
    methods = {}
    adjudicable = [r for r in writes if r["expected"] != UNKNOWN]
    for name in ("B0", "B1", "B2", "P"):
        methods[name] = dict(
            correct=sum(r[name] == r["expected"] for r in writes),
            total=len(writes),
            adjudicable=len(adjudicable),
            adjudicable_decisions=sum(r[name] != UNKNOWN for r in adjudicable),
            correct_inconclusive=sum(r[name] == r["expected"] == UNKNOWN for r in writes),
        )
    return dict(scope="synthetic smoke check; not a held-out result",
                b2_scope="direct endpoint only; separate path agreement checks in tests",
                counts=methods, cases=rows)


if __name__ == "__main__":
    print(json.dumps(evaluate(), indent=2, sort_keys=True))

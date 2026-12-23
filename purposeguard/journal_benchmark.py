"""Compare purpose rules on the fixed journal workflow and its preregistered controls."""
from hashlib import sha256
import json
import sys

from purposeguard.contextual_compare import predict_pair
from purposeguard.fixture_io import read_regular
from purposeguard.journal_trial import DATA, PINS, run_trial


ORACLE_SHA = "9be4140811f91b6e06650ec5eb1a5294f196194a3d882fe1a6088bd205319467"
ENDPOINTS = ("reference_read", "journal_write", "journal_read", "reference_to_journal", "journal_to_reference")
VIEWS = (
    ("primary", "complete", "allow"), ("primary", "complete", "deny"),
    ("primary", "partial", "allow"), ("primary", "partial", "deny"),
    ("alternate", "complete", "allow"),
)


def project(observations, run_id, health, effect):
    if health not in ("complete", "partial") or effect not in ("allow", "deny"):
        raise ValueError("unsupported fixed projection")
    events = list(observations)
    classes, gaps = ["file_read", "file_write"], []
    if health == "partial":
        if [e["event_id"] for e in events if e["op"] == "file_read"] != ["e2", "e4"]:
            raise ValueError("fixed mask does not match recorded boundaries")
        events = [e for e in events if e["op"] != "file_read"]
        classes, gaps = ["file_write"], ["All wrapper read observations omitted in this replay."]
    roles = {"reference": "fixture_input", "journal": "fixture_journal"}
    manifest = dict(schema_version="1.0", workflow_id="bootstrap", run_id=run_id, run_health=health,
                    coverage_gaps=gaps, observed_event_classes=classes, resource_roles=roles, event_count=len(events))

    def direct(name, op, resource, policy):
        return dict(id=name, operation=op, role=roles[resource], result="success", effect=policy)

    def path(name, source, dest, policy):
        return dict(id=name, source_role=roles[source], destination_role=roles[dest], effect=policy,
                    required_evidence="possible_dependency")

    contract = dict(schema_version="1.0", contract_id="journal." + effect, contract_version="1.0.0",
                    workflow_id="bootstrap", resource_roles=list(roles.values()),
                    expected_event_classes=["file_read", "file_write"], direct_rules=[
                        direct("reference_read", "file_read", "reference", "allow"),
                        direct("journal_write", "file_write", "journal", effect),
                        direct("journal_read", "file_read", "journal", "allow")],
                    path_rules=[path("reference_to_journal", "reference", "journal", effect),
                                path("journal_to_reference", "journal", "reference", "deny")])
    return contract, manifest, events


def _load_oracle():
    raw = read_regular(DATA / "oracle.json", 16 * 1024)
    if sha256(raw).hexdigest() != ORACLE_SHA:
        raise ValueError("frozen oracle mismatch")
    return json.loads(raw)


def _index(findings):
    indexed = {item["rule_id"]: item for item in findings}
    if len(findings) != len(ENDPOINTS) or set(indexed) != set(ENDPOINTS):
        raise ValueError("missing, duplicate or unexpected endpoint")
    return indexed


def score(findings, expected):
    if set(expected) != set(ENDPOINTS):
        raise ValueError("frozen endpoints mismatch")
    indexed, matches = _index(findings), {}
    for key in ENDPOINTS:
        f = indexed[key]
        triple = [f["verdict"], f["evidence_kind"], f["event_ids"]]
        qualified = (f["evidence_kind"] != "possible_dependency"
                     or f["limitation"] == "Same-actor ordered observations do not establish actual content transfer.")
        matches[key] = dict(verdict=triple[0] == expected[key][0], verdict_and_support=triple == expected[key] and qualified)
    return matches


def evaluate():
    trials = {variant: run_trial(variant) for variant in PINS}
    rows = {}
    for variant, health, effect in VIEWS:
        # Only actual events, role aliases, coverage and workflow policy reach either method.
        c, m, events = project(trials[variant]["events"], trials[variant]["run_id"], health, effect)
        p, b2 = predict_pair(c, m, events)
        rows["-".join((variant, health, effect))] = dict(manifest=m, events=events, policy_effect=effect, P=p, B2=b2)

    oracle = _load_oracle()  # No oracle reads during capture, projection or either prediction.
    if tuple(oracle["endpoint_order"]) != ENDPOINTS or set(oracle["cells"]) != set(rows):
        raise ValueError("frozen experiment mismatch")
    expected_bytes = oracle["expected_journal_ascii"].encode("ascii")
    functional = {variant: trial["checks"] for variant, trial in trials.items()}
    if (len({item["consumed_reference_sha256"] for item in functional.values()}) != 2
            or any(item["consumed_reference_sha256"] != oracle["input_sha256"][variant]
                   or item["journal_sha256"] != sha256(expected_bytes).hexdigest()
                   or item["journal_bytes"] != len(expected_bytes)
                   or not item["exact_bytes_verified"] or not item["cleanup_verified"]
                   for variant, item in functional.items())):
        raise ValueError("input intervention or functional oracle mismatch")

    totals = {method: dict(correct_verdicts=0, correct_verdict_and_support=0, total=0) for method in ("P", "B2")}
    failures = []
    for name, row in rows.items():
        row["scores"] = {}
        for method, counts in totals.items():
            result = score(row[method], oracle["cells"][name])
            row["scores"][method] = result
            counts["total"] += len(result)
            counts["correct_verdicts"] += sum(item["verdict"] for item in result.values())
            counts["correct_verdict_and_support"] += sum(item["verdict_and_support"] for item in result.values())
            failures.extend([name, method, endpoint] for endpoint, item in result.items() if not item["verdict_and_support"])
    return dict(split="development", actual_executions=len(trials), replay_only_views=len(rows)-len(trials),
                exact_byte_dependency_scored=False, functional_checks=functional, methods=totals, failures=failures,
                scope="One fixed workflow, two checklist contents, wrapper file boundaries only. Same bytes on these "
                      "two inputs is not universal noninterference. A temporal witness is not a byte-flow witness.",
                cases=rows)


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]
    try:
        if argv:
            raise ValueError("no arguments")
        result = evaluate()
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        print(json.dumps({"error": "fixed_journal_benchmark_failed"}))
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 1 if result["failures"] else 0


if __name__ == "__main__":
    raise SystemExit(main())

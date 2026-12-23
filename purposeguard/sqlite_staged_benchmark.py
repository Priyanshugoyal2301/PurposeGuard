"""Equal-input comparison for the frozen staged SQLite development workload."""
import copy
import json
from pathlib import Path
import sys
import tempfile

from purposeguard.benchmark import _direct, _reference_path
from purposeguard.replay import replay
from purposeguard.sqlite_staged_trial import MODES, TrialError, _oracle, run_trial
from purposeguard.witness_benchmark import pairwise_witness


UNKNOWN = "inconclusive"
ENDPOINTS = ("source_read", "stage_write", "final_write", "source_to_stage", "stage_to_final", "source_to_final")
# Independent witness IDs follow the unique, predeclared complete trace layouts
# in the frozen oracle; do not use either detector to select these labels.
_FROZEN_IDS = {
    "preview": (("e1",), (), (), (), (), ()),
    "relay": (("e1",), ("e2",), ("e4",), ("e1", "e2"), ("e3", "e4"), ()),
    "direct": (("e1",), (), ("e2",), (), (), ("e1", "e2")),
}
_CONFIG_FIELDS = ("case_id", "workflow", "run_health", "intermediate_effect", "final_effect", "omit_event_id")


def _project(trial, config, gap):
    """Use the actual run; only the declared offline coverage mask can remove an event."""
    if set(config) != set(_CONFIG_FIELDS) or not trial["fixture_check_passed"]:
        raise TrialError("invalid fixed projection")
    workflow = config["workflow"]
    manifest = copy.deepcopy(trial["manifest"])
    events = [dict(event) for event in trial["observations"]]
    if workflow != manifest["workflow_id"] or manifest["run_health"] != "complete":
        raise TrialError("expected complete actual workflow")
    if config["run_health"] == "partial":
        if workflow != "relay" or config["omit_event_id"] != "e3":
            raise TrialError("unsupported coverage projection")
        masked = [event for event in events if event["event_id"] == "e3"]
        if len(masked) != 1 or (masked[0]["actor_id"], masked[0]["op"], masked[0]["resource_id"]) != (
            "export-worker", "file_read", "stage-data"
        ):
            raise TrialError("declared mask not found")
        events = [event for event in events if event["event_id"] != "e3"]
        manifest.update(run_health="partial", coverage_gaps=[gap], event_count=len(events))
    elif config["run_health"] != "complete" or config["omit_event_id"] is not None:
        raise TrialError("unsupported coverage projection")
    intermediate, final = config["intermediate_effect"], config["final_effect"]
    if intermediate not in ("allow", "deny") or final not in ("allow", "deny"):
        raise TrialError("unknown policy effect")
    def event_rule(key, operation, role, effect):
        return dict(id=key, operation=operation, role=role, result="success", effect=effect)
    def path_rule(key, source, destination, effect):
        return dict(id=key, source_role=source, destination_role=destination, effect=effect,
                    required_evidence="possible_dependency")
    contract = dict(schema_version="1.0", contract_id="sqlite-staged." + config["case_id"],
                    contract_version="1.0.0", workflow_id=workflow,
                    resource_roles=sorted(set(manifest["resource_roles"].values())),
                    expected_event_classes=["file_read", "file_write"],
                    direct_rules=[
                        event_rule("source_read", "file_read", "fixture_input", "allow"),
                        event_rule("stage_write", "file_write", "fixture_intermediate", intermediate),
                        event_rule("final_write", "file_write", "fixture_output", final),
                    ],
                    path_rules=[
                        path_rule("source_to_stage", "fixture_input", "fixture_intermediate", intermediate),
                        path_rule("stage_to_final", "fixture_intermediate", "fixture_output", final),
                        path_rule("source_to_final", "fixture_input", "fixture_output", final),
                    ])
    return contract, manifest, events


def _baseline(contract, manifest, events):
    """Independent existing direct/paired rules plus equivalent visible evidence."""
    health, roles = manifest["run_health"], manifest["resource_roles"]
    common = events, roles, health
    findings = []
    for rule in contract["direct_rules"]:
        verdict = _direct(*common, rule)
        ids = []
        if verdict != UNKNOWN:
            scoped = [event for event in events if event["op"] == rule["operation"]
                      and roles[event["resource_id"]] == rule["role"]]
            matching = [item["event_id"] for item in scoped if item["result"] == rule["result"]]
            ids = matching if rule["effect"] == "allow" or verdict == "violation" else [
                item["event_id"] for item in scoped]
        findings.append(dict(rule_id=rule["id"], verdict=verdict, event_ids=ids,
                             evidence_kind="observed" if ids else "insufficient",
                             limitation="Direct observed rule evidence does not establish content transfer." if ids
                             else "Insufficient observations for the direct rule."))
    for rule in contract["path_rules"]:
        verdict = _reference_path(*common, rule)
        witness = pairwise_witness(events, roles, rule["source_role"], rule["destination_role"])
        if verdict != UNKNOWN and witness is None:
            raise TrialError("contextual baseline witness mismatch")
        ids = list(witness) if verdict != UNKNOWN else []
        findings.append(dict(rule_id=rule["id"], verdict=verdict, event_ids=ids,
                             evidence_kind="possible_dependency" if ids else "insufficient",
                             limitation="Same-actor ordered observations do not establish actual content transfer." if ids
                             else "Insufficient observations for this possible dependency rule."))
    return findings


def _ordered_findings(findings):
    by_id = {finding["rule_id"]: finding for finding in findings}
    if len(findings) != len(ENDPOINTS) or set(by_id) != set(ENDPOINTS):
        raise TrialError("detector endpoint mismatch")
    return [by_id[endpoint] for endpoint in ENDPOINTS]


def _predict(contract, manifest, events):
    # Production replay and contextual baseline see the exact same event list,
    # contract, roles and declared coverage; functional output values are absent.
    with tempfile.TemporaryDirectory(prefix="purposeguard-sqlite-compare-") as folder:
        c, m, t = (Path(folder) / name for name in ("contract.json", "manifest.json", "trace.jsonl"))
        c.write_text(json.dumps(contract), encoding="utf-8")
        m.write_text(json.dumps(manifest), encoding="utf-8")
        t.write_text("".join(json.dumps(event) + "\n" for event in events), encoding="utf-8")
        report = replay(c, m, t)
    return _ordered_findings(report["findings"]), _ordered_findings(_baseline(contract, manifest, events))


def _expected_evidence(case):
    expected = case["expected"]
    output = []
    for index, (verdict, ids) in enumerate(zip(expected, _FROZEN_IDS[case["workflow"]])):
        if verdict == UNKNOWN:
            output.append(dict(event_ids=[], evidence_kind="insufficient"))
        else:
            if not ids or case["omit_event_id"] in ids:
                raise TrialError("frozen verdict lacks a permitted witness")
            output.append(dict(event_ids=list(ids), evidence_kind="observed" if index < 3 else "possible_dependency"))
    if len(output) != len(ENDPOINTS) or len(expected) != len(ENDPOINTS):
        raise TrialError("frozen endpoint count")
    return output


def _score(findings, expected, evidence):
    if len(findings) != len(ENDPOINTS) or [finding["rule_id"] for finding in findings] != list(ENDPOINTS):
        raise TrialError("detector endpoint mismatch")
    labels = [finding["verdict"] == verdict for finding, verdict in zip(findings, expected)]
    support = [
        finding["event_ids"] == witness["event_ids"] and finding["evidence_kind"] == witness["evidence_kind"]
        and (witness["evidence_kind"] != "possible_dependency"
             or "do not establish actual content transfer" in finding["limitation"])
        for finding, witness in zip(findings, evidence)
    ]
    return dict(verdict_matches=labels, evidence_matches=support)


def evaluate():
    oracle = _oracle()
    if tuple(oracle["endpoints"]) != ENDPOINTS:
        raise TrialError("frozen endpoint mismatch")
    trials = {mode: run_trial(mode) for mode in MODES}
    if not all(item["fixture_check_passed"] for item in trials.values()):
        raise TrialError("fixed application trial failed")
    rows = []
    # Prediction inputs deliberately omit each case's frozen expected labels;
    # score only in the second loop, after all predictions are collected.
    for case in oracle["cases"]:
        config = {key: case[key] for key in _CONFIG_FIELDS}
        contract, manifest, events = _project(trials[config["workflow"]], config, oracle["partial_gap"])
        p, b2 = _predict(contract, manifest, events)
        rows.append(dict(case_id=config["case_id"], workflow=config["workflow"],
                         run_id=manifest["run_id"], run_health=manifest["run_health"],
                         intermediate_effect=config["intermediate_effect"], final_effect=config["final_effect"],
                         omitted_event=config["omit_event_id"], coverage_gaps=manifest["coverage_gaps"],
                         observed_event_classes=manifest["observed_event_classes"],
                         resource_roles=manifest["resource_roles"], event_count=manifest["event_count"],
                         # Retain the normalized evidence and measured worker-clock
                         # offsets (not a performance endpoint) for repeat inspection.
                         events=events, P=p, B2=b2))
    for row, case in zip(rows, oracle["cases"]):
        expected = case["expected"]
        evidence = _expected_evidence(case)
        row.update(expected=expected, expected_evidence=evidence,
                   scores={method: _score(row[method], expected, evidence) for method in ("P", "B2")})
    counts = {}
    for method in ("P", "B2"):
        pairs = [(finding, expected, label_ok, evidence_ok)
                 for row in rows for finding, expected, label_ok, evidence_ok in zip(
                     row[method], row["expected"], row["scores"][method]["verdict_matches"],
                     row["scores"][method]["evidence_matches"])]
        counts[method] = dict(
            total=len(pairs), correct_verdicts=sum(x[2] for x in pairs),
            correct_verdict_and_evidence=sum(x[2] and x[3] for x in pairs),
            adjudicable=sum(x[1] != UNKNOWN for x in pairs),
            adjudicable_decisions=sum(x[1] != UNKNOWN and x[0]["verdict"] != UNKNOWN for x in pairs),
            correct_inconclusive=sum(x[1] == UNKNOWN and x[2] for x in pairs),
        )
    failures = [row["case_id"] for row in rows if not all(
        all(score["verdict_matches"]) and all(score["evidence_matches"])
        for score in row["scores"].values())]
    return dict(
        scope="One self-authored development family; three actual workflows, four policy/coverage replays; not independent samples.",
        split="development", actual_executions=len(trials), replay_only_cases=len(rows)-len(trials),
        exact_byte_dependency_scored=False,
        endpoints=list(ENDPOINTS),
        functional_observations={mode: {key: trial[key] for key in (
            "summary", "stage_created", "final_created", "distinct_workers", "cleanup_verified")}
            for mode, trial in trials.items()},
        methods=counts, paired_verdict_agreements=sum(
            p["verdict"] == b2["verdict"] for row in rows for p, b2 in zip(row["P"], row["B2"])),
        cases=rows, failures=failures,
    )


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    try:
        if args:
            raise TrialError("no arguments accepted")
        result = evaluate()
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        print(json.dumps({"error": {"code": "sqlite_staged_benchmark_failed",
                                    "message": "The frozen local comparison could not complete."}}, sort_keys=True))
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 1 if result["failures"] else 0


if __name__ == "__main__":
    raise SystemExit(main())

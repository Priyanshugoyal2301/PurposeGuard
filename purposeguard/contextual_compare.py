"""Shared equal-input adapter for small, fixed offline development comparisons."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from purposeguard.benchmark import _direct, _reference_path
from purposeguard.replay import replay
from purposeguard.witness_benchmark import pairwise_witness


def contextual_findings(contract, manifest, events):
    """Independent existing direct/paired rules plus equivalent visible evidence."""
    health, roles = manifest["run_health"], manifest["resource_roles"]
    common = events, roles, health
    findings = []
    for rule in contract["direct_rules"]:
        verdict = _direct(*common, rule)
        ids = []
        if verdict != "inconclusive":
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
        if verdict != "inconclusive" and witness is None:
            raise ValueError("contextual baseline witness mismatch")
        ids = list(witness) if verdict != "inconclusive" else []
        findings.append(dict(rule_id=rule["id"], verdict=verdict, event_ids=ids,
                             evidence_kind="possible_dependency" if ids else "insufficient",
                             limitation="Same-actor ordered observations do not establish actual content transfer." if ids
                             else "Insufficient observations for this possible dependency rule."))
    return findings


def predict_pair(contract, manifest, events):
    """Return production and independently computed reference findings; no scorer inputs."""
    with TemporaryDirectory(prefix="purposeguard-compare-") as folder:
        c, m, t = (Path(folder) / name for name in ("contract.json", "manifest.json", "trace.jsonl"))
        c.write_text(json.dumps(contract), encoding="utf-8")
        m.write_text(json.dumps(manifest), encoding="utf-8")
        t.write_text("".join(json.dumps(event) + "\n" for event in events), encoding="utf-8")
        findings = replay(c, m, t)["findings"]
    return findings, contextual_findings(contract, manifest, events)

"""Replay reviewed local trace files without running submitted code."""
import argparse
from collections import defaultdict
import json
import os
from pathlib import Path
import re
import stat
import sys

from jsonschema import Draft202012Validator
from referencing import Registry

from purposeguard.provenance import candidate_path

SCHEMAS = Path(__file__).resolve().parents[1] / "schemas"
OPS = {"file_read", "file_write"}
MAX_EVENTS = 10_000
MAX_LINE = 16 * 1024
MAX_TRACE = 8 * 1024 * 1024
MAX_DOC = 256 * 1024
MAX_EVIDENCE = 128
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,95}")


class InputError(ValueError):
    """A malformed or inconsistent replay input."""


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise InputError("duplicate JSON key")
        result[key] = value
    return result


def _nonfinite(_):
    raise InputError("nonfinite JSON value")


def _decode(data, label):
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=_pairs, parse_constant=_nonfinite)
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise InputError(f"{label}: invalid JSON") from exc


def _local(path):
    if str(path).startswith(("\\\\", "//")):
        raise InputError("only local file paths are accepted")
    return path


def _input(path):
    path = _local(path)
    if not path.is_file():
        raise InputError("input must be a regular file")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise InputError("input must be a regular file")
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def _document(path, label):
    with _input(path) as stream:
        data = stream.read(MAX_DOC + 1)
    if len(data) > MAX_DOC:
        raise InputError(f"{label}: size limit exceeded")
    return _decode(data, label)


def _validator(name):
    schema = _document(SCHEMAS / f"{name}.schema.json", f"{name} schema")
    return Draft202012Validator(schema, registry=Registry())


def _validate(validator, value, label):
    error = next(validator.iter_errors(value), None)
    if error is not None:
        raise InputError(f"{label}: schema check failed ({error.validator})")


def _identifier(value):
    return isinstance(value, str) and IDENTIFIER.fullmatch(value) is not None


def _texts(values, limit):
    return (isinstance(values, list) and len(values) <= limit
            and all(isinstance(value, str) and 1 <= len(value) <= 1024 for value in values)
            and len(set(values)) == len(values))


def _manifest(data, contract):
    keys = {"schema_version", "run_id", "workflow_id", "run_health", "coverage_gaps",
            "observed_event_classes", "resource_roles", "event_count"}
    if not isinstance(data, dict) or data.keys() != keys:
        raise InputError("manifest: expected v1 fields")
    coverage, gaps = data["observed_event_classes"], data["coverage_gaps"]
    aliases, count, health = data["resource_roles"], data["event_count"], data["run_health"]
    if (data["schema_version"] != "1.0" or data["workflow_id"] != contract["workflow_id"]
            or not _identifier(data["run_id"]) or health not in ("complete", "partial", "failed")
            or not _texts(coverage, len(OPS)) or not set(coverage) <= OPS
            or not _texts(gaps, 64) or bool(gaps) != (health != "complete")
            or type(count) is not int or not 0 <= count <= MAX_EVENTS
            or not isinstance(aliases, dict) or len(aliases) > 4096
            or any(not _identifier(alias) or role not in contract["resource_roles"]
                   for alias, role in aliases.items())):
        raise InputError("manifest: invalid values or contract mismatch")
    if health == "complete" and not set(contract["expected_event_classes"]) <= set(coverage):
        raise InputError("manifest: complete run lacks required class coverage")


def _contract_semantics(contract):
    if contract["path_rules"] and not OPS <= set(contract["expected_event_classes"]):
        raise InputError("contract: path rules require both read and write coverage classes")
    seen = set()
    for name, fields in (("direct_rules", ("operation", "role", "result")),
                         ("path_rules", ("source_role", "destination_role"))):
        selectors = set()
        for rule in contract[name]:
            selector = tuple(rule[field] for field in fields)
            if rule["id"] in seen or selector in selectors:
                raise InputError("contract: duplicate rule ID or selector")
            seen.add(rule["id"])
            selectors.add(selector)
            if any(rule[field] not in contract["resource_roles"] for field in fields if field.endswith("role")):
                raise InputError("contract: unknown resource role")
            if name == "direct_rules" and rule["operation"] not in contract["expected_event_classes"]:
                raise InputError("contract: rule operation not covered by contract")


def _observations(path, manifest, validator):
    groups = defaultdict(list)
    ordered = []
    seen = set()
    sequence = elapsed = -1
    count = total = 0
    with _input(path) as stream:
        while raw := stream.readline(MAX_LINE + 1):
            count += 1
            total += len(raw)
            if len(raw) > MAX_LINE or total > MAX_TRACE or count > MAX_EVENTS:
                raise InputError("trace: size limit exceeded")
            label = f"trace line {count}"
            event = _decode(raw, label)
            _validate(validator, event, label)
            eid, seq, ns = event["event_id"], event["sequence"], event["elapsed_ns"]
            role = manifest["resource_roles"].get(event["resource_id"])
            if (type(seq) is not int or type(ns) is not int or seq <= sequence or ns < elapsed
                    or event["run_id"] != manifest["run_id"] or eid in seen or role is None
                    or event["op"] not in manifest["observed_event_classes"]):
                raise InputError(f"{label}: trace reference, ordering, or coverage mismatch")
            seen.add(eid)
            ordered.append(event)
            sequence, elapsed = seq, ns
            groups[(event["op"], role)].append((event["result"], eid))
    if count != manifest["event_count"]:
        raise InputError("trace: manifest event count mismatch")
    return groups, ordered


def _finding(rule_id, verdict, ids, scope, limitation):
    if len(ids) > MAX_EVIDENCE:
        limitation += " Only the first supporting event IDs are shown."
    return dict(rule_id=rule_id, verdict=verdict, scope=scope,
                evidence_kind="observed" if ids else "insufficient",
                event_ids=ids[:MAX_EVIDENCE], limitation=limitation)


def replay(contract_path, manifest_path, trace_path):
    contract = _document(contract_path, "contract")
    _validate(_validator("contract"), contract, "contract")
    _contract_semantics(contract)
    manifest = _document(manifest_path, "manifest")
    _manifest(manifest, contract)
    events, ordered = _observations(trace_path, manifest, _validator("event"))
    health = manifest["run_health"]
    findings = []
    for rule in contract["direct_rules"]:
        operation, role = rule["operation"], rule["role"]
        observed = events[(operation, role)]
        matching = [eid for result, eid in observed if result == rule["result"]]
        scope = f"Direct rule for {operation} on role {role}."
        if health != "failed" and rule["effect"] == "deny" and matching:
            verdict, ids = "violation", matching
            why = "The denied event was directly observed; this does not establish content flow."
        elif health == "complete" and (matching if rule["effect"] == "allow" else observed):
            verdict = "conforms_on_observed_trace"
            ids = matching if rule["effect"] == "allow" else [eid for _, eid in observed]
            why = "This finding is limited to the named rule and supplied observations."
        else:
            verdict, ids = "inconclusive", []
            why = "Run coverage or supporting observations are insufficient for this rule."
        findings.append(_finding(rule["id"], verdict, ids, scope, why))
    for rule in contract["path_rules"]:
        ids = candidate_path(ordered, manifest["resource_roles"], rule["source_role"],
                             rule["destination_role"]) if health != "failed" else None
        if ids and (rule["effect"] == "deny" or health == "complete"):
            verdict = "violation" if rule["effect"] == "deny" else "conforms_on_observed_trace"
            findings.append(dict(
                rule_id=rule["id"], verdict=verdict, scope="Declared possible dependency.",
                evidence_kind="possible_dependency", event_ids=list(ids),
                limitation="Same-actor ordered observations do not establish actual content transfer.",
            ))
        else:
            findings.append(_finding(rule["id"], "inconclusive", [], "Path rule.",
                                     "Insufficient observations for this possible dependency rule."))
    gaps = []
    if health != "complete":
        gaps.append("Manifest declares incomplete observation coverage.")
        gaps.extend(f"Unobserved event class: {op}." for op in sorted(
            set(contract["expected_event_classes"]) - set(manifest["observed_event_classes"])))
    report = dict(schema_version="1.0", run_id=manifest["run_id"],
                  contract_id=contract["contract_id"], contract_version=contract["contract_version"],
                  workflow_id=contract["workflow_id"], run_health=health,
                  coverage_gaps=gaps, findings=sorted(findings, key=lambda item: item["rule_id"]))
    _validate(_validator("report"), report, "report")
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("contract", "manifest", "trace"):
        parser.add_argument(f"--{name}", required=True, type=Path)
    parser.add_argument("--out", type=Path, help="create a new report file instead of writing stdout")
    parser.add_argument('--format', choices=('json', 'html'), default='json')
    args = parser.parse_args(argv)
    try:
        report = replay(args.contract, args.manifest, args.trace)
        if args.format == "html":
            from purposeguard.render import render_report
            contents = render_report(report)
        else:
            contents = json.dumps(report, ensure_ascii=True, sort_keys=True, indent=2)
        body = (contents + "\n").encode("utf-8")
        if args.out is None:
            sys.stdout.buffer.write(body)
        else:
            with _local(args.out).open("xb") as stream:
                stream.write(body)
    except InputError as exc:
        print(f"purposeguard: {exc}", file=sys.stderr)
        return 2
    except OSError:
        print("purposeguard: unable to read input or create output", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

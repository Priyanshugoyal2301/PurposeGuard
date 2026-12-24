"""Compare two explicitly supplied, declared assessment identities offline."""
import argparse
import json
from pathlib import Path
import re

from purposeguard.cli_options import StoreOnce
from purposeguard.replay import InputError, _decode, _input


FIELDS = {
    "schema_version", "component", "dependencies_complete", "dependencies", "contract",
    "workflow", "environment_sha256", "evaluator",
}
MAX_MANIFEST_BYTES = 32 * 1024
MAX_DEPENDENCIES = 64
NAME = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?")
TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+:-]{0,95}")
DIGEST = re.compile(r"[0-9a-f]{64}")
LIMITATION = "Compares declared identities only; neither source authentication nor a security verdict."
INVALID = "invalid_manifest"


def _object(value, keys):
    if not isinstance(value, dict) or value.keys() != keys:
        raise InputError("invalid identity shape")
    return value


def _text(value, pattern):
    if not isinstance(value, str) or pattern.fullmatch(value) is None:
        raise InputError("invalid identity field")
    return value


def _component(value):
    fields = _object(value, {"name", "version", "artifact_sha256"})
    return (
        _text(fields["name"], NAME), _text(fields["version"], TOKEN),
        _text(fields["artifact_sha256"], DIGEST),
    )


def _normalize(manifest):
    value = _object(manifest, FIELDS)
    if value["schema_version"] != "1.0" or value["dependencies_complete"] is not True:
        raise InputError("unsupported or incomplete declared identity")
    component = _component(value["component"])
    deps = value["dependencies"]
    if not isinstance(deps, list) or len(deps) > MAX_DEPENDENCIES:
        raise InputError("invalid dependency closure")
    dependencies = tuple(sorted(_component(entry) for entry in deps))
    if len({entry[0] for entry in dependencies}) != len(dependencies):
        raise InputError("ambiguous dependency identity")
    contract = _object(value["contract"], {"id", "version", "sha256"})
    workflow = _object(value["workflow"], {"id", "definition_sha256"})
    evaluator = _object(value["evaluator"], {"version", "build_sha256"})
    return {
        "component.name": component[0],
        "component.version": component[1],
        "component.artifact_sha256": component[2],
        "dependencies": dependencies,
        "contract.id": _text(contract["id"], TOKEN),
        "contract.version": _text(contract["version"], TOKEN),
        "contract.sha256": _text(contract["sha256"], DIGEST),
        "workflow.id": _text(workflow["id"], TOKEN),
        "workflow.definition_sha256": _text(workflow["definition_sha256"], DIGEST),
        "environment_sha256": _text(value["environment_sha256"], DIGEST),
        "evaluator.version": _text(evaluator["version"], TOKEN),
        "evaluator.build_sha256": _text(evaluator["build_sha256"], DIGEST),
    }


def _result(reason, fields=()):
    applicable = reason == "scope_match"
    return {
        "status": "applicable_to_exact_scope" if applicable else "reassessment_required",
        "prior_evidence_applicable": applicable,
        "reason": reason,
        "changed_fields": list(fields),
        "limitation": LIMITATION,
    }


def compare(prior, candidate):
    """A match means only that evidence scopes match as declared in both manifests."""
    try:
        previous, current = _normalize(prior), _normalize(candidate)
    except InputError:
        return _result(INVALID)
    changed = sorted(field for field in previous if previous[field] != current[field])
    return _result("scope_changed", changed) if changed else _result("scope_match")


def _snapshot(path):
    with _input(path) as stream:
        data = stream.read(MAX_MANIFEST_BYTES + 1)
    if len(data) > MAX_MANIFEST_BYTES:
        raise InputError("identity manifest exceeds size bound")
    return _decode(data, "assessment identity")


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        # Even an unknown Windows path supplied as an argument must not be echoed.
        raise InputError("invalid arguments")


def main(argv=None):
    parser = _Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--prior", type=Path, required=True, action=StoreOnce)
    parser.add_argument("--candidate", type=Path, required=True, action=StoreOnce)
    try:
        args = parser.parse_args(argv)
        result = compare(_snapshot(args.prior), _snapshot(args.candidate))
    except (OSError, InputError):
        result = _result(INVALID)
    print(json.dumps(result, sort_keys=True))
    return {"scope_match": 0, "scope_changed": 1, INVALID: 2}[result["reason"]]


if __name__ == "__main__":
    raise SystemExit(main())

"""Compare explicitly selected local file bytes with a declared assessment identity."""
from hashlib import sha256
import json
import sys

from purposeguard.assessment_identity import MAX_DEPENDENCIES, MAX_MANIFEST_BYTES, _normalize, _Parser
from purposeguard.cli_options import StoreOnce
from purposeguard.replay import InputError, _decode
from purposeguard.source_kit import _path, _read


MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_TOTAL_BYTES = 64 * 1024 * 1024
_FIELDS = {
    "component": "component.artifact_sha256",
    "contract": "contract.sha256",
    "workflow": "workflow.definition_sha256",
    "evaluator": "evaluator.build_sha256",
    "environment": "environment_sha256",
}


def _selection(raw):
    if raw == "-":
        raise InputError("explicit local file required")
    return _path(raw)


def _check(args):
    named = args.dependency or []
    dependencies = dict(named)
    if len(named) > MAX_DEPENDENCIES or len(named) != len(dependencies):
        raise InputError("invalid dependency selection")

    record = _read(_selection(args.identity), MAX_MANIFEST_BYTES)
    identity = _normalize(_decode(record, "assessment identity"))
    declared = {name: digest for name, _, digest in identity["dependencies"]}
    if dependencies.keys() != declared.keys():
        raise InputError("incorrect dependency selection")

    expected = {field: identity[field] for field in _FIELDS.values()}
    paths = {field: _selection(getattr(args, role)) for role, field in _FIELDS.items()}
    for name, digest in declared.items():
        field = f"dependencies.{name}.artifact_sha256"
        expected[field] = digest
        paths[field] = _selection(dependencies[name])

    # Each explicit role is observed independently in a stable caller-controlled
    # directory. These reads are not a transaction or a record of runtime use.
    fields = sorted(expected)
    mismatches, remaining = [], MAX_TOTAL_BYTES
    for field in fields:
        data = _read(paths[field], min(MAX_FILE_BYTES, remaining))
        remaining -= len(data)
        if sha256(data).hexdigest() != expected[field]:
            mismatches.append(field)
        del data
    return {
        "identity_file_check_version": "1.0", "scope": "selected_file_hashes_only",
        "status": "mismatch" if mismatches else "match", "identity_sha256": sha256(record).hexdigest(),
        "checked_fields": fields, "mismatched_fields": mismatches,
        "source_authenticated": False, "dependency_completeness_verified": False,
        "runtime_binding_verified": False, "safety_certified": False,
    }


def main(argv=None):
    parser = _Parser(prog="python -m purposeguard identity-files", description=__doc__,
                     add_help=False, allow_abbrev=False)
    parser.add_argument("--help", action="store_true", help="show this help and exit")
    for role in ("identity", *_FIELDS):
        parser.add_argument("--" + role, required=True, action=StoreOnce)
    parser.add_argument("--dependency", action="append", nargs=2, metavar=("NAME", "PATH"),
                        help="select one file per declared dependency; repeat for each name")
    args = list(sys.argv[1:] if argv is None else argv)
    if args == ["--help"]:
        parser.print_help()
        return 0
    try:
        if "--help" in args or len(args) > 12 + 3 * MAX_DEPENDENCIES:
            raise InputError("invalid arguments")
        report = _check(parser.parse_args(args))
        wire = json.dumps(report, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n"
        sys.stdout.buffer.write(wire)
    except (OSError, ValueError, TypeError, RecursionError):
        print("invalid identity file check request", file=sys.stderr)
        return 2
    return int(report["status"] == "mismatch")


if __name__ == "__main__":
    raise SystemExit(main())

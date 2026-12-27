"""Check selected file identities, then replay recorded observations without running the component."""
import copy
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

from purposeguard.assessment_identity import MAX_DEPENDENCIES, MAX_MANIFEST_BYTES, _normalize, _Parser
from purposeguard.cli_options import StoreOnce
from purposeguard.evidence_receipt import FIXED, VERDICTS, _canonical, _digest
from purposeguard.identity_files import _check, _FIELDS, _selection
from purposeguard.replay import InputError, MAX_DOC, MAX_TRACE, _decode, replay
from purposeguard.source_kit import _read


def _snapshot(directory, name, data):
    path = Path(directory) / name
    if path.write_bytes(data) != len(data):
        raise InputError("incomplete snapshot")
    return path


def _assessment_details(args):
    named = args.dependency or []
    names = {name for name, _ in named}
    if len(names) != len(named) or len(named) > MAX_DEPENDENCIES:
        raise InputError("invalid dependency selection")
    record = _read(_selection(args.identity), MAX_MANIFEST_BYTES)
    identity = _normalize(_decode(record, "assessment identity"))
    if names != {name for name, _, _ in identity["dependencies"]}:
        raise InputError("incorrect dependency selection")

    # Stable local directories are assumed. Only the per-role bytes are bound:
    # selected files need not be those used when the trace was originally produced.
    contract = _read(_selection(args.contract), MAX_DOC)
    with TemporaryDirectory(prefix="purposeguard-assessment-") as directory:
        selected = copy.copy(args)
        selected.identity = str(_snapshot(directory, "identity", record))
        contract_path = _snapshot(directory, "contract", contract)
        selected.contract = str(contract_path)
        check = _check(selected)
        result = {
            "assessment_record_version": "1.0", "scope": "selected_identity_and_recorded_replay",
            "status": "identity_mismatch", "identity_file_check": check, "replay_receipt": None,
            "source_authenticated": False, "dependency_completeness_verified": False,
            "runtime_binding_verified": False, "safety_certified": False,
        }
        if check["status"] == "mismatch":
            # Replay selections are required CLI options, but their paths and
            # contents are intentionally not inspected on this branch.
            return result, None

        policy = _decode(contract, "contract")
        labels = (("contract_id", "contract.id"), ("contract_version", "contract.version"),
                  ("workflow_id", "workflow.id"))
        if not isinstance(policy, dict) or any(policy.get(k) != identity[v] for k, v in labels):
            raise InputError("inconsistent contract identity")
        snapshots = [contract_path]
        digests = {"contract": _digest(contract)}
        for role, limit in (("manifest", MAX_DOC), ("trace", MAX_TRACE)):
            data = _read(_selection(getattr(args, role)), limit)
            snapshots.append(_snapshot(directory, role, data))
            digests[role] = _digest(data)
        report = replay(*snapshots)
        counts = dict.fromkeys(VERDICTS, 0)
        for finding in report["findings"]:
            counts[finding["verdict"]] += 1
        result["status"] = "recorded_only"
        result["replay_receipt"] = dict(FIXED, inputs_sha256=digests,
                                        report_sha256=_digest(_canonical(report)),
                                        run_health=report["run_health"], verdict_counts=counts)
        return result, report


def _assessment(args):
    # Preserve the existing record-only interface and canonical wire bytes.
    return _assessment_details(args)[0]


def _selectors(parser):
    for role in ("identity", *_FIELDS, "manifest", "trace"):
        parser.add_argument("--" + role, required=True, action=StoreOnce)
    parser.add_argument("--dependency", action="append", nargs=2, metavar=("NAME", "PATH"),
                        help="select one file per declared dependency; repeat for each name")


def main(argv=None):
    parser = _Parser(prog="python -m purposeguard assessment-record", description=__doc__,
                     add_help=False, allow_abbrev=False)
    parser.add_argument("--help", action="store_true", help="show this help and exit")
    _selectors(parser)
    args = list(sys.argv[1:] if argv is None else argv)
    if args == ["--help"]:
        parser.print_help()
        return 0
    try:
        if "--help" in args or len(args) > 16 + 3 * MAX_DEPENDENCIES:
            raise InputError("invalid arguments")
        result = _assessment(parser.parse_args(args))
        data = _canonical(result) + b"\n"
        count = sys.stdout.buffer.write(data)
        if type(count) is not int or count != len(data):
            raise InputError("incomplete record output")
        sys.stdout.buffer.flush()
    except (OSError, ValueError, TypeError, RecursionError):
        print("invalid assessment record request", file=sys.stderr)
        return 2
    return int(result["status"] == "identity_mismatch")


if __name__ == "__main__":
    raise SystemExit(main())

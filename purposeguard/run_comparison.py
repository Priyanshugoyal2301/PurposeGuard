"""Compare two local recorded runs under one shared contract, without executing either workload."""
import argparse
import hashlib
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

from purposeguard.cli_options import StoreOnce
from purposeguard.replay import InputError, MAX_DOC, MAX_TRACE, OPS, replay
from purposeguard.source_kit import _path, _read


_LIMITS = {"contract": MAX_DOC, "prior_manifest": MAX_DOC, "prior_trace": MAX_TRACE,
           "current_manifest": MAX_DOC, "current_trace": MAX_TRACE}
_LIMITATION = ("Compares recorded rule verdicts under identical contract bytes; "
               "not proof of security, source identity or equivalent coverage.")


_CLASS_GAPS = {f"Unobserved event class: {op}.": op for op in OPS}


def _comparison_details(args):
    paths, digests, sides, reports, missing_classes = {}, {}, {}, {}, {}
    with TemporaryDirectory(prefix="purposeguard-compare-") as directory:
        # Snapshot each selected role once; this is not an atomic multi-file capture.
        for role, limit in _LIMITS.items():
            raw = getattr(args, role)
            if raw == "-":
                raise InputError("file required")
            data = _read(_path(raw), limit)
            paths[role] = Path(directory) / role
            if paths[role].write_bytes(data) != len(data):
                raise OSError("incomplete snapshot")
            digests[role] = hashlib.sha256(data).hexdigest()

        for side in ("prior", "current"):
            manifest, trace = side + "_manifest", side + "_trace"
            report = replay(paths["contract"], paths[manifest], paths[trace])
            sides[side] = {"manifest_sha256": digests[manifest], "trace_sha256": digests[trace],
                           "run_health": report["run_health"],
                           "coverage_gap_count": len(report["coverage_gaps"])}
            # Use only known replay-generated labels, never free-form manifest gaps.
            missing_classes[side] = [_CLASS_GAPS[gap] for gap in report["coverage_gaps"]
                                     if gap in _CLASS_GAPS]
            reports[side] = {f["rule_id"]: {k: f[k] for k in ("verdict", "evidence_kind", "event_ids")}
                             for f in report["findings"]}

    prior, current = reports["prior"], reports["current"]
    if prior.keys() != current.keys():
        raise InputError("inconsistent rules")
    findings = [{"rule_id": rule, "prior": prior[rule], "current": current[rule],
                 "verdict_changed": prior[rule]["verdict"] != current[rule]["verdict"]}
                for rule in sorted(prior)]
    comparison = {"comparison_version": "1.0", "scope": "same_contract_recorded_runs",
                  "source_authenticated": False, "safety_certified": False,
                  "cross_run_event_identity_established": False, "contract_sha256": digests["contract"],
                  **sides, "findings": findings, "verdict_changes": sum(f["verdict_changed"] for f in findings),
                  "limitation": _LIMITATION}
    return comparison, missing_classes


def _compare(args):
    return _comparison_details(args)[0]


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise InputError("invalid comparison options")


def main(argv=None):
    parser = _Parser(prog="python -m purposeguard run-compare", description=__doc__,
                     allow_abbrev=False, add_help=False)
    for role in _LIMITS:
        parser.add_argument("--" + role.replace("_", "-"), required=True, action=StoreOnce)
    parser.add_argument("--help", action="store_true", help="show this help and exit")
    args = list(sys.argv[1:] if argv is None else argv)
    if args == ["--help"]:
        parser.print_help()
        return 0
    try:
        if "--help" in args:
            raise InputError("standalone help only")
        result = _compare(parser.parse_args(args))
        wire = json.dumps(result, ensure_ascii=True, allow_nan=False, sort_keys=True,
                          separators=(",", ":")).encode("ascii") + b"\n"
        sys.stdout.buffer.write(wire)
    except (OSError, ValueError, TypeError, RecursionError):
        print("invalid run comparison request", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

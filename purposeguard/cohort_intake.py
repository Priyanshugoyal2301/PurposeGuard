"""Review a bounded, declared benchmark cohort without retrieving or scoring artifacts."""
from hashlib import sha256
import json
import re
import sys

from purposeguard.identity_files import _selection
from purposeguard.replay import InputError, _decode
from purposeguard.source_kit import _read

MAX_MANIFEST_BYTES = 256 * 1024
MAX_GROUPS = 64
_SLUG = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?")
_DIGEST = re.compile(r"[0-9a-f]{64}")
_TOP = {"schema_version", "cohort_id", "scope", "development", "holdout"}
_GROUP = {"family", "ancestry", "artifact_sha256"}
_HOLDOUT = _GROUP | {"provenance_receipt_sha256", "license_receipt_sha256", "cases"}
_CASE = {"case_id", "workflow_sha256", "contract_sha256", "oracle_sha256",
         "expected_authorization", "capture_completeness", "expected_verdict"}
_CONFORMS = "conforms_on_observed_trace"
_VIOLATION = "violation"
_INCONCLUSIVE = "inconclusive"
_CELLS = {
    ("allow", "complete"): (_CONFORMS,),
    ("allow", "partial"): (_INCONCLUSIVE,),
    ("deny", "complete"): (_VIOLATION,),
    ("deny", "partial"): (_VIOLATION, _INCONCLUSIVE),
}
_FLAGS = ("source_authenticated", "license_verified", "independence_verified",
          "reviewer_authenticated", "execution_authorized", "study_qualified")


def _require(condition):
    if not condition:
        raise InputError("invalid cohort declaration")


def _object(value, fields):
    _require(type(value) is dict and value.keys() == fields)


def _text(value, pattern):
    _require(type(value) is str and pattern.fullmatch(value) is not None)
    return value


def _unique(value, seen):
    _require(value not in seen)
    seen.add(value)


def _case(case, case_ids, oracles, cells, cell_counts, outcome_counts):
    _object(case, _CASE)
    _unique(_text(case["case_id"], _SLUG), case_ids)
    _unique(_text(case["oracle_sha256"], _DIGEST), oracles)
    for field in ("workflow_sha256", "contract_sha256"):
        _text(case[field], _DIGEST)
    auth, capture, verdict = (case[k] for k in (
        "expected_authorization", "capture_completeness", "expected_verdict"))
    _require(all(type(value) is str for value in (auth, capture, verdict)))
    cell = (auth, capture)
    _require(cell in _CELLS and verdict in _CELLS[cell])
    _unique(cell, cells)
    cell_counts[".".join(cell)] += 1
    outcome_counts[verdict] += 1


def _review(raw):
    """Check structural declarations only; no referenced artifact is accessed."""
    _require(type(raw) is bytes and 0 < len(raw) <= MAX_MANIFEST_BYTES)
    doc = _decode(raw, "cohort declaration")
    _object(doc, _TOP)
    _require(doc["schema_version"] == "1.0")
    _text(doc["cohort_id"], _SLUG)
    scope = doc["scope"]
    _require(type(scope) is str and scope in ("synthetic_rehearsal", "external_candidate"))
    development, holdout = doc["development"], doc["holdout"]
    _require(type(development) is list and 1 <= len(development) <= MAX_GROUPS
             and type(holdout) is list and 2 <= len(holdout) <= MAX_GROUPS)
    families, ancestries, artifacts = set(), set(), set()
    case_ids, oracles = set(), set()
    cell_counts = {".".join(cell): 0 for cell in _CELLS}
    outcome_counts = {verdict: 0 for verdict in (_CONFORMS, _VIOLATION, _INCONCLUSIVE)}
    for groups, is_holdout in ((development, False), (holdout, True)):
        for group in groups:
            _object(group, _HOLDOUT if is_holdout else _GROUP)
            _unique(_text(group["family"], _SLUG), families)
            _unique(_text(group["ancestry"], _SLUG), ancestries)
            _unique(_text(group["artifact_sha256"], _DIGEST), artifacts)
            if is_holdout:
                for field in ("provenance_receipt_sha256", "license_receipt_sha256"):
                    _text(group[field], _DIGEST)
                cases = group["cases"]
                _require(type(cases) is list and len(cases) == len(_CELLS))
                cells = set()
                for case in cases:
                    _case(case, case_ids, oracles, cells, cell_counts, outcome_counts)
                _require(cells == _CELLS.keys())
    return dict(schema_version="1.0", status="declaration_valid_for_review_only", scope=scope,
                manifest_sha256=sha256(raw).hexdigest(), development_groups=len(development),
                holdout_groups=len(holdout), holdout_cases=len(case_ids), cell_counts=cell_counts,
                outcome_counts=outcome_counts, **dict.fromkeys(_FLAGS, False))


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    if args == ["--help"]:
        print("usage: python -m purposeguard cohort-intake --manifest PATH")
        return 0
    try:
        _require(len(args) == 2 and args[0] == "--manifest"
                 and type(args[1]) is str and not args[1].startswith("-"))
        report = _review(_read(_selection(args[1]), MAX_MANIFEST_BYTES))
        wire = json.dumps(report, sort_keys=True, separators=(",", ":"), allow_nan=False)
        sys.stdout.buffer.write(wire.encode("ascii") + b"\n")
    except (OSError, ValueError, TypeError, RecursionError, OverflowError):
        print("purposeguard: invalid cohort declaration", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

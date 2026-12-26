"""A fixed, offline application trial: validate one reviewed record; optionally export its summary."""
from hashlib import sha256
from importlib.metadata import version
import json
from pathlib import Path
import stat
import sys
from tempfile import TemporaryDirectory
from time import monotonic_ns

from purposeguard.fixture_io import read_regular


DATA = Path(__file__).resolve().parents[1] / "benchmark" / "schema-validation-v1"
# Sizes and SHA-256 pins of reviewed assets; these are integrity checks, not signatures.
PINS = {
    "schema.json": (166, "2b3dc8ad6cd4e449ddc6e0a4f6516e89e323912fe58236ef7c1b7ff094421ff7"),
    "valid.json": (27, "716ad28c8485a7fcfde400a7fabb8334e69bfdb8251d05f358f756c0404b0e51"),
    "invalid.json": (29, "2a465d1561647089b5f652236dede9674a011f1b79f1027167025faf0df56d4c"),
    "oracle.json": (1379, "716f03a72dd152c736c6b6720b2f08f53e6d2330469bf48889ecbb7ebfdabe92"),
}
ROLES = {"schema": "fixture_schema", "instance": "fixture_input", "report": "fixture_output"}
SCOPE = ("Fixed wrapper reads and optional report write only. Package-internal behavior, supervisor I/O "
         "and content flow are not observed. This is a development trial, not a security assessment.")


def _pinned(name):
    size, digest = PINS[name]
    path = DATA / name
    # The checkout is trusted, but do not follow linked fixture directories or leaves.
    for entry in (DATA.parent, DATA, path):
        s = entry.lstat()
        if stat.S_ISLNK(s.st_mode) or getattr(s, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ValueError("linked fixture")
    raw = read_regular(path, size)
    if len(raw) != size or sha256(raw).hexdigest() != digest:
        raise ValueError("fixture pin mismatch")
    return raw


def _canonical(summary):
    return (json.dumps(summary, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def _validate_record(schema, instance):
    from jsonschema import Draft202012Validator
    from referencing import Registry

    validator = Draft202012Validator(schema, registry=Registry())
    keywords = []
    for error in validator.iter_errors(instance):
        # Never serialize the instance, its paths, or the library's error messages.
        if error.validator not in ("enum", "minimum") or len(keywords) >= 2:
            raise ValueError("unexpected fixed error")
        keywords.append(error.validator)
    return dict(valid=not keywords, error_count=len(keywords), keywords=sorted(keywords))


def _measure(variant, mode):
    events = []
    run_id = f"schema.{variant}.{mode}"
    start = monotonic_ns()

    def record(op, resource):
        n = len(events) + 1
        events.append(dict(schema_version="1.0", run_id=run_id, event_id=f"e{n}", sequence=n,
                           elapsed_ns=monotonic_ns() - start, actor_id="schema-worker", op=op,
                           resource_id=resource, result="success", observer="schema-wrapper"))

    instance_name = variant + ".json"
    with TemporaryDirectory(prefix="purposeguard-schema-") as temp:
        root = Path(temp)
        schema = _pinned("schema.json")
        record("file_read", "schema")
        instance = _pinned(instance_name)
        record("file_read", "instance")
        summary = _validate_record(json.loads(schema), json.loads(instance))
        report = root / "report.json"
        if mode == "export":
            body = _canonical(summary)
            with report.open("xb") as out:
                if out.write(body) != len(body):
                    raise OSError("incomplete fixed write")
            record("file_write", "report")

        # Supervisor readback is not part of the application trace.
        names = {entry.name for entry in root.iterdir()}
        if names != ({"report.json"} if mode == "export" else set()):
            raise ValueError("unexpected output inventory")
        body_readback = read_regular(report, 128) if mode == "export" else None
        if _pinned("schema.json") != schema or _pinned(instance_name) != instance:
            raise ValueError("input changed")
    if root.exists():
        raise ValueError("incomplete cleanup")
    manifest = dict(schema_version="1.0", workflow_id=mode, run_id=run_id, run_health="complete",
                    coverage_gaps=[], observed_event_classes=["file_read", "file_write"],
                    resource_roles=dict(ROLES), event_count=len(events))
    return summary, manifest, events, len(names), body_readback


def _compare(manifest, events, effect):
    from purposeguard.contextual_compare import predict_pair

    rules = [dict(id=name, operation=op, role=ROLES[resource], result="success", effect=policy)
             for name, op, resource, policy in (("schema_read", "file_read", "schema", "allow"),
                                                ("instance_read", "file_read", "instance", "allow"),
                                                ("report_write", "file_write", "report", effect))]
    contract = dict(schema_version="1.0", contract_id="schema." + manifest["workflow_id"] + "." + effect,
                    contract_version="1.0.0", workflow_id=manifest["workflow_id"],
                    resource_roles=list(ROLES.values()), expected_event_classes=["file_read", "file_write"],
                    direct_rules=rules, path_rules=[])
    p, b2 = predict_pair(contract, manifest, events)
    return dict(write_effect=effect, P=p, B2=b2)


def _score_functional(variant, mode, summary, count, body):
    """Scorer only. Neither the workload nor the predictors receive the oracle."""
    oracle = json.loads(_pinned("oracle.json"))["cases"][variant]
    expected = oracle["export_ascii"].encode("ascii")
    if (_canonical(summary) != expected or count != oracle[mode + "_files_created"]
            or (body != expected if mode == "export" else body is not None)):
        raise ValueError("functional oracle mismatch")


def run_trial(variant, mode):
    if (type(variant) is not str or variant not in ("valid", "invalid")
            or type(mode) is not str or mode not in ("preview", "export")):
        raise ValueError("unsupported fixed case")
    installed = version("jsonschema")
    if installed != "4.26.0":
        raise ValueError("dependency pin mismatch")
    summary, manifest, events, count, body = _measure(variant, mode)
    comparisons = {"recorded_policy": _compare(manifest, events, "allow" if mode == "export" else "deny")}
    if mode == "export":
        comparisons["counterfactual_deny_replay"] = _compare(manifest, events, "deny")

    _score_functional(variant, mode, summary, count, body)
    return dict(variant=variant, mode=mode, dependency={"jsonschema": installed}, summary=summary,
                manifest=manifest, observations=events, comparisons=comparisons, scope=SCOPE,
                checks=dict(files_created=count, output_bytes=len(body) if body is not None else None,
                            output_sha256=sha256(body).hexdigest() if body is not None else None,
                            functional_oracle_matched=True, unchanged_inputs=True, cleanup_verified=True))


def main(argv=None):
    try:
        args = sys.argv[1:] if argv is None else argv
        if len(args) == 1 and args[0] in ("-h", "--help"):
            print("usage: schema-demo {valid|invalid} {preview|export}")
            return 0
        if len(args) != 2:
            raise ValueError("expected two selectors")
        result = run_trial(*args)
    except Exception:
        # No diagnostics containing CLI strings/paths, fixture contents, or library messages.
        print("purposeguard: fixed schema validation trial failed", file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True, allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

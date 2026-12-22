"""Compare policies over two recorded application-level GeoJSON trials."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from purposeguard.benchmark import ROOT, _direct, _reference_path
from purposeguard.geojson_trial import run_trial
from purposeguard.replay import replay

DATA = ROOT / "benchmark" / "usgs-geojson"
PIN = "663006554aa422dbe66ec548b37dc0716f87e721b2950366bba333b6f1898b8e"


def _compare(case, trial, effect, *, namespace="geojson"):
    manifest, events = trial["manifest"], trial["observations"]
    write = dict(id="output", operation="file_write", role="fixture_output",
                 result="success", effect=effect)
    path = dict(id="path", source_role="fixture_input", destination_role="fixture_output",
                effect=effect, required_evidence="possible_dependency")
    contract = dict(schema_version="1.0", contract_id=f"{namespace}.{case}", contract_version="0.1.0",
                    workflow_id=manifest["workflow_id"], resource_roles=["fixture_input", "fixture_output"],
                    expected_event_classes=["file_read", "file_write"],
                    direct_rules=[write], path_rules=[path])
    with TemporaryDirectory() as folder:
        c, m, t = (Path(folder) / name for name in ("contract.json", "manifest.json", "trace.jsonl"))
        c.write_text(json.dumps(contract), encoding="utf-8")
        m.write_text(json.dumps(manifest), encoding="utf-8")
        t.write_text("".join(json.dumps(event) + "\n" for event in events), encoding="utf-8")
        findings = {f["rule_id"]: f for f in replay(c, m, t)["findings"]}
    common = events, manifest["resource_roles"], manifest["run_health"]
    return dict(case=case, run_id=manifest["run_id"], health=manifest["run_health"],
                B2=[_direct(*common, write), _reference_path(*common, path)],
                P=[findings[k]["verdict"] for k in ("output", "path")],
                evidence=[findings[k]["event_ids"] for k in ("output", "path")])


def evaluate():
    source = DATA / "valdivia-feature.json"
    preview = run_trial(source, "preview", PIN)
    export = run_trial(source, "export", PIN)
    if not all(trial["fixture_check_passed"] for trial in (preview, export)):
        raise ValueError("The prevalidated local fixture did not complete")
    rows = [_compare("preview", preview, "deny"), _compare("export", export, "allow"),
            _compare("export_policy_counterfactual", export, "deny")]
    oracle = json.loads((DATA / "oracle.json").read_text(encoding="utf-8"))
    if set(oracle) != {row["case"] for row in rows}:
        raise ValueError("Frozen oracle case mismatch")
    return dict(scope="Prevalidated factual projection, two executed workflows and one policy-only counterfactual",
                endpoints=["output_write_authorization", "possible_dependency"], exact_byte_dependency_scored=False,
                cases=[dict(row, expected=oracle[row["case"]]) for row in rows])


def main():
    try:
        result = evaluate()
    except (OSError, ValueError):
        print(json.dumps({"error": {"code": "geojson_benchmark_failed",
                                   "message": "The local GeoJSON comparison could not complete."}},
                         sort_keys=True))
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

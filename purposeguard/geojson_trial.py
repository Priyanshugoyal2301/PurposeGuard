"""Summarize a reviewed, pinned local USGS historical earthquake Feature projection."""
import argparse
import hashlib
import json
import math
import re
from pathlib import Path
import tempfile
import time

from purposeguard.replay import InputError, _decode, _input, replay

ROOT = Path(__file__).resolve().parents[1]
LIMIT = 2 * 1024 * 1024
EXPECTED = {"event_id": "official19600522191120_30", "magnitude": 9.5}


def _summarize(data):
    feature = _decode(data, "GeoJSON")
    if not isinstance(feature, dict) or feature.get("type") != "Feature":
        raise InputError("expected a GeoJSON Feature")
    # This input is an attributed projection, not a complete GeoJSON Feature.
    if feature.keys() != {"type", "id", "properties"}:
        raise InputError("expected the reviewed Feature projection fields")
    props = feature["properties"]
    if not isinstance(props, dict) or props.keys() != {"mag"}:
        raise InputError("expected only the projected magnitude")
    event_id = feature.get("id")
    mag = props["mag"]
    if (not isinstance(event_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,96}", event_id)
            or type(mag) not in (int, float) or not -2 <= mag <= 12
            or not math.isfinite(mag)):
        raise InputError("invalid earthquake fields")
    return {"event_id": event_id, "magnitude": mag}


def run_trial(source, workflow, expected_sha256):
    """Read once; export only inside temporary storage; observe wrapper operations only."""
    if workflow not in ("preview", "export") or not re.fullmatch("[0-9a-f]{64}", expected_sha256):
        raise InputError("invalid workflow or expected digest")
    run_id = f"geojson-{workflow}"
    events, gaps = [], []
    start = time.monotonic_ns()

    def observe(operation, resource, result):
        sequence = len(events) + 1
        events.append({
            "schema_version": "1.0", "run_id": run_id, "event_id": f"e{sequence}",
            "sequence": sequence, "elapsed_ns": time.monotonic_ns() - start,
            "actor_id": "geojson-wrapper", "op": operation, "resource_id": resource,
            "result": result, "observer": "application",
        })

    with tempfile.TemporaryDirectory(prefix="purposeguard-geojson-") as temp:
        folder = Path(temp)
        output = folder / "earthquake-summary.json"
        summary = None
        try:
            with _input(source) as stream:
                data = stream.read(LIMIT + 1)
        except (OSError, InputError):
            observe("file_read", "earthquake-input", "failure")
            gaps.append("The wrapper could not read the reviewed input.")
        else:
            observe("file_read", "earthquake-input", "success")
            try:
                if len(data) > LIMIT or hashlib.sha256(data).hexdigest() != expected_sha256:
                    raise InputError("input bytes do not match the expected snapshot")
                summary = _summarize(data)
                if summary != EXPECTED:
                    summary = None
                    raise InputError("event differs from the independent reference")
            except InputError:
                gaps.append("Snapshot or fixed reference check failed.")
        if not gaps and workflow == "export":
            try:
                with output.open("x", encoding="utf-8") as stream:
                    json.dump(summary, stream, sort_keys=True)
            except OSError:
                observe("file_write", "earthquake-summary", "failure")
                gaps.append("The GeoJSON wrapper could not finish the export.")
            else:
                observe("file_write", "earthquake-summary", "success")
        present = output.is_file()
        verified = False
        if not gaps:
            try:
                verified = summary == EXPECTED and (
                    not present if workflow == "preview"
                    else present and json.loads(output.read_text(encoding="utf-8")) == EXPECTED
                )
            except (OSError, ValueError):
                pass
            if not verified:
                gaps.append("The GeoJSON result did not pass its independent fixture check.")
        manifest = {
            "schema_version": "1.0", "run_id": run_id, "workflow_id": workflow,
            "run_health": "failed" if gaps else "complete", "coverage_gaps": gaps,
            "observed_event_classes": ["file_read", "file_write"], "event_count": len(events),
            "resource_roles": {"earthquake-input": "fixture_input",
                               "earthquake-summary": "fixture_output"},
        }
        manifest_path, trace_path = folder / "manifest.json", folder / "events.jsonl"
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        trace_path.write_text("".join(json.dumps(event) + "\n" for event in events),
                              encoding="utf-8")
        contract = ROOT / "fixtures" / "synthetic" / "contracts" / f"{workflow}.json"
        return {
            "summary": summary, "output_created": present, "fixture_check_passed": verified,
            "capture_scope": "Explicit application boundaries of the reviewed GeoJSON workload",
            "data_scope": "USGS historical earthquake reference; one reviewed Feature projection, not held out",
            "observations": events, "manifest": manifest, "report": replay(contract, manifest_path, trace_path),
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--workflow", required=True, choices=("preview", "export"))
    args = parser.parse_args()
    try:
        result = run_trial(args.input, args.workflow, args.sha256)
    except (OSError, InputError):
        print(json.dumps({"error": {"code": "geojson_trial_failed",
                                   "message": "The local GeoJSON trial could not complete."}},
                         sort_keys=True))
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["fixture_check_passed"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
